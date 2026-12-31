"""Local SOAR reference implementation; response actions are simulations."""
import hashlib
import hmac
import ipaddress
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool


class Alert(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    event_id: str = Field(min_length=1, max_length=128)
    source: Literal['siem', 'edr', 'identity']
    observed_at: AwareDatetime
    asset: str = Field(min_length=1, max_length=128)
    category: Literal['phishing', 'malware', 'credential_abuse']
    severity: int = Field(ge=1, le=5, strict=True)
    criticality: int = Field(ge=1, le=5, strict=True)
    confidence: int = Field(ge=0, le=100, strict=True)
    ip: str = Field(max_length=64)


class Decision(BaseModel):
    model_config = ConfigDict(extra='forbid', str_strip_whitespace=True)
    approve: StrictBool
    expected_event_count: int | None = Field(default=None, ge=1, strict=True)
    reason: str = Field(min_length=5, max_length=500)


def create_app(path=None, ingest_key=None, analyst_key=None):
    path = path or os.getenv('SOAR_DB', 'soar.db')
    ingest_key = ingest_key or os.getenv('SOAR_INGEST_KEY', '')
    analyst_key = analyst_key or os.getenv('SOAR_ANALYST_KEY', '')
    if min(len(ingest_key), len(analyst_key)) < 32 or ingest_key == analyst_key:
        raise RuntimeError('Configure distinct keys of at least 32 characters')
    app = FastAPI(title='SOC Automation Reference', docs_url=None, redoc_url=None, openapi_url=None)

    @contextmanager
    def db():
        conn = sqlite3.connect(path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, asset TEXT, category TEXT, bucket TEXT, score INTEGER, status TEXT DEFAULT 'pending', UNIQUE(asset,category,bucket));
        CREATE TABLE IF NOT EXISTS events(source TEXT,event_id TEXT,digest TEXT,case_id INTEGER,payload TEXT,PRIMARY KEY(source,event_id));
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts TEXT,actor TEXT,action TEXT,case_id INTEGER,detail TEXT);
        CREATE INDEX IF NOT EXISTS events_by_case ON events(case_id);
        CREATE INDEX IF NOT EXISTS audit_by_case ON audit(case_id, id);''')

    def require(expected):
        def check(authorization: str = Header(default='')):
            if not hmac.compare_digest(authorization.encode(), ('Bearer '+expected).encode()):
                raise HTTPException(401, 'Unauthorized', headers={'WWW-Authenticate':'Bearer'})
        return check

    ingest = require(ingest_key)
    analyst = require(analyst_key)

    def audit(c, actor, action, case_id, detail):
        c.execute('INSERT INTO audit(ts,actor,action,case_id,detail) VALUES(?,?,?,?,?)', (datetime.now(timezone.utc).isoformat(),actor,action,case_id,detail))

    @app.post('/alerts', dependencies=[Depends(ingest)])
    def receive(a: Alert):
        try:
            ip = ipaddress.ip_address(a.ip)
        except ValueError:
            raise HTTPException(422, 'Invalid IP address') from None
        payload = a.model_dump(mode='json')
        payload['observed_at'] = a.observed_at.astimezone(timezone.utc).isoformat()
        payload['ip'] = str(ip)
        raw = json.dumps(payload, sort_keys=True)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        bucket = payload['observed_at'][:13]
        score = round(10*a.severity + 6*a.criticality + .2*a.confidence)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT * FROM events WHERE source=? AND event_id=?',(a.source,a.event_id)).fetchone()
            if old:
                if old['digest'] != digest:
                    raise HTTPException(409,'Conflicting event identifier')
                return {'case_id':old['case_id'],'duplicate':True}
            c.execute("INSERT INTO cases(asset,category,bucket,score) VALUES(?,?,?,?) ON CONFLICT(asset,category,bucket) DO UPDATE SET score=max(score,excluded.score), status='pending'",(a.asset,a.category,bucket,score))
            case_id = c.execute('SELECT id FROM cases WHERE asset=? AND category=? AND bucket=?',(a.asset,a.category,bucket)).fetchone()[0]
            c.execute('INSERT INTO events VALUES(?,?,?,?,?)',(a.source,a.event_id,digest,case_id,raw))
            audit(c,'ingest','alert_received',case_id,json.dumps({'ip_global':ip.is_global,'score':score}))
            return {'case_id':case_id,'duplicate':False,'score':score}

    @app.get('/cases', dependencies=[Depends(analyst)])
    def cases():
        with db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM cases ORDER BY score DESC,id LIMIT 100')]

    @app.get('/cases/{case_id}', dependencies=[Depends(analyst)])
    def case_detail(case_id: int):
        """Return a consistent snapshot even if another alert arrives during review."""
        with db() as c:
            c.execute('BEGIN')
            case = c.execute('SELECT * FROM cases WHERE id=?', (case_id,)).fetchone()
            if not case:
                raise HTTPException(404, 'Case not found')
            events = [
                json.loads(row['payload'])
                for row in c.execute(
                    'SELECT payload FROM events WHERE case_id=? ORDER BY rowid', (case_id,)
                )
            ]
            trail = [
                dict(row)
                for row in c.execute(
                    'SELECT * FROM audit WHERE case_id=? ORDER BY id', (case_id,)
                )
            ]
            return dict(case=dict(case), event_count=len(events), events=events, audit=trail)

    @app.post('/cases/{case_id}/decision', dependencies=[Depends(analyst)])
    def decide(case_id: int, decision: Decision):
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT status FROM cases WHERE id=?',(case_id,)).fetchone()
            if not row:
                raise HTTPException(404,'Case not found')
            if row['status'] != 'pending':
                raise HTTPException(409,'Already decided')
            if decision.expected_event_count is not None:
                count = c.execute(
                    'SELECT COUNT(*) FROM events WHERE case_id=?', (case_id,)
                ).fetchone()[0]
                if count != decision.expected_event_count:
                    raise HTTPException(409, 'Evidence changed. Review the case again.')
            status = 'simulation_approved' if decision.approve else 'rejected'
            c.execute('UPDATE cases SET status=? WHERE id=?',(status,case_id))
            audit(c,'analyst',status,case_id,decision.reason)
            return {'status':status,'external_action_executed':False}

    @app.get('/audit', dependencies=[Depends(analyst)])
    def history():
        with db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 100')]
    return app
