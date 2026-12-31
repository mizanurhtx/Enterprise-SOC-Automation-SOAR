# Verifying a case from ingestion to review

Use a fresh Python 3.12 environment. From the repository root run the following.

```bash
python -m pip install -r requirements-dev.txt
python -m samples.review
python -m pytest -q
```

The sample creates its own SQLite database in a temporary folder. Repeating the command starts a fresh case. The first synthetic alert scores 88. An exact retry produces no second record. An additional EDR event changes the case and makes the first review stale. Refreshing the evidence allows a simulated rejection.

| Check | Expected result |
|---|---|
| Ingestion key used to read a case | HTTP 401 |
| Unknown case with valid analyst credentials | HTTP 404 |
| Decision contains a string for approval or a blank reason | HTTP 422 |
| Submitted event count differs from the latest snapshot | HTTP 409 |
| Valid rejection after refresh | Two events and three audit entries |
| New distinct event after a decision | Case returns to pending |

The [workflow](.github/workflows/ci.yml) also builds the image, runs it on loopback with temporary role keys, checks the analyst endpoint and submits a test alert. These checks exercise local software behavior. Production integrations and external response actions are outside the lab.
