# Enterprise SOC Automation & SOAR

A defensive security engineering reference implementation for authenticated alert ingestion, deterministic triage, incident correlation and analyst-controlled response simulation. Built for reproducible local evaluation using synthetic telemetry, not production deployment.

## Architecture

```mermaid
flowchart LR
 A[SIEM / EDR / identity fixtures] --> B[Authenticated ingestion API]
 B --> C[Schema validation and deduplication]
 C --> D[Risk scoring and hourly correlation]
 D --> E[(SQLite cases and evidence)]
 E --> F[Authenticated analyst API]
 F --> G[Approve or reject simulation]
 B --> H[(Audit records)]
 G --> H
```

## Run locally

Python 3.11+ recommended. Install `requirements-dev.txt` in a virtual environment. Generate two distinct random keys using `python -c "import secrets; print(secrets.token_urlsafe(32))"` twice. Set `SOAR_INGEST_KEY` and `SOAR_ANALYST_KEY` in your shell or secret manager. Never commit them. Start with `uvicorn app:create_app --factory --host 127.0.0.1 --port 8000`.

Use `python -m pytest -q` for the regression suite. The sample client reads keys from the environment and sends synthetic alerts to loopback only.

## API contract

| Method | Route | Credential |
|---|---|---|
| POST | /alerts | Ingestion bearer key |
| GET | /cases | Analyst bearer key |
| POST | /cases/{case_id}/decision | Analyst bearer key |
| GET | /audit | Analyst bearer key |

Keys are supplied in the Authorization header. Missing or incorrect keys return 401. No JWT, OAuth, individual user identity or refresh tokens are implemented. Restart with new keys to rotate. Keys are held in process memory; use TLS before any remote transport. Never use real telemetry in this lab.

## Triage policy

Score = 10 × severity (1–5) + 6 × criticality (1–5) + 0.2 × confidence (0–100), rounded to an integer. Range 16–100. This is a transparent prioritization heuristic, not a calibrated probability. Events correlate by asset, category and UTC hour; cases retain the highest score. A new event reopens a previously decided case. Exact duplicate source/event IDs are idempotent; conflicting payloads return 409. IP context is local classification only, not threat intelligence reputation.

## Operational limitations

Shared role keys do not establish individual accountability. Audit records are transactional but not tamper-evident. No live connectors, external containment, durable queue, retry worker, rate limiting, pagination beyond the first 100 results, retention policy or production TLS termination is implemented. Fixed-hour correlation can split related events across boundaries. Docker and GitHub Actions configurations are supplied but not executed in the authoring environment. Use synthetic data only.

## References

- NIST incident response guidance: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK: https://attack.mitre.org/
- FastAPI: https://fastapi.tiangolo.com/

These references inform the design; this project does not claim certification or formal compliance.
