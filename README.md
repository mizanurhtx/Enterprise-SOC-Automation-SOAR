# SOC Automation and SOAR

A FastAPI and SQLite reference implementation that turns synthetic SIEM, EDR, and identity alerts into cases for analyst review. It validates alert payloads, deduplicates retries, prioritizes cases, and records simulated response decisions.

## Run a complete case locally

Use a Python 3.12 virtual environment in the repository root.

```bash
python -m pip install -r requirements-dev.txt
python -m samples.review
python -m pytest -q
```

The in-process exercise generates temporary role keys and a disposable database. Expect a score of 88, a deduplicated retry, a blocked stale review, two events and three audit records. The analyst rejects the simulated response. No listener or live service is needed.

For a running instance, request `GET /cases/{case_id}` with the analyst key. Inspect the events and audit history. Send the returned `event_count` as `expected_event_count` with a Boolean `approve` and a specific `reason` when posting a decision. If new evidence has arrived, the server returns 409. Fetch and assess the case again. Older clients that omit the optional count skip this protection.

## Walkthrough

Submit a synthetic alert using the ingestion key, then retrieve the case with the analyst key. Replay the same alert and verify that it returns the existing case. Use the analyst key to record a decision with a reason, then read the audit trail. The [application](app.py) contains the access controls, scoring, correlation, and decision handling. The [CI workflow](.github/workflows/ci.yml) defines the regression command.

## Architecture

```mermaid
flowchart TD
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
| GET | /cases/{case_id} | Analyst bearer key |
| POST | /cases/{case_id}/decision | Analyst bearer key |
| GET | /audit | Analyst bearer key |

Keys are supplied in the Authorization header. Missing or incorrect keys return 401. No JWT, OAuth, individual user identity or refresh tokens are implemented. Restart with new keys to rotate. Keys are held in process memory; use TLS before any remote transport. Never use real telemetry in this lab.

## Triage policy

Score = 10 × severity (1–5) + 6 × criticality (1–5) + 0.2 × confidence (0–100), rounded to an integer. Range 16–100. This is a transparent prioritization heuristic, not a calibrated probability. Events correlate by asset, category and UTC hour; cases retain the highest score. A new event reopens a previously decided case. Exact duplicate source/event IDs are idempotent; conflicting payloads return 409. IP context is local classification only, not threat intelligence reputation.

## Operational limitations

Shared role keys do not establish individual accountability. Audit records are transactional but not tamper-evident. No live connectors, external containment, durable queue, retry worker, rate limiting, pagination beyond the first 100 results, retention policy or production TLS termination is implemented. Fixed-hour correlation can split related events across boundaries. Use synthetic data only.

## References

- NIST incident response guidance: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- MITRE ATT&CK: https://attack.mitre.org/
- FastAPI: https://fastapi.tiangolo.com/

These references inform the design; this project does not claim certification or formal compliance.
