"""Rehearse a full analyst decision in process with disposable credentials."""
import secrets
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from app import create_app

EVENT = {
    "event_id": "lab-001", "source": "identity", "observed_at": "2026-12-01T10:00:00Z",
    "asset": "lab-host", "category": "credential_abuse", "severity": 4,
    "criticality": 5, "confidence": 90, "ip": "192.0.2.1",
}


def exercise(client, ingest, analyst):
    def submit(event):
        response = client.post("/alerts", headers=ingest, json=event)
        response.raise_for_status()
        return response.json()

    case = submit(EVENT)
    url = f"/cases/{case['case_id']}"
    if case["score"] != 88 or not submit(EVENT)["duplicate"]:
        raise RuntimeError("Unexpected score or retry behavior")
    snapshot = client.get(url, headers=analyst).raise_for_status().json()
    review = {"approve": False, "reason": "Synthetic exercise",
              "expected_event_count": snapshot["event_count"]}
    submit(dict(EVENT, event_id="lab-002", source="edr"))
    stale = client.post(url + "/decision", headers=analyst, json=review)
    if stale.status_code != 409:
        raise RuntimeError("Expected stale review to be refused")
    latest = client.get(url, headers=analyst).raise_for_status().json()
    review["expected_event_count"] = latest["event_count"]
    decision = client.post(url + "/decision", headers=analyst, json=review)
    decision.raise_for_status()
    final = client.get(url, headers=analyst).raise_for_status().json()
    if final["case"]["status"] != "rejected" or decision.json()["external_action_executed"]:
        raise RuntimeError("Unexpected decision")
    if final["event_count"] != 2 or len(final["audit"]) != 3:
        raise RuntimeError("Unexpected evidence or audit count")
    print("PASS | score 88 | retry deduplicated | stale review blocked")
    print("2 events | 3 audit entries | rejected | no external action")


def main():
    i_key, a_key = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory() as directory:
        app = create_app(str(Path(directory) / "test.db"), i_key, a_key)
        with TestClient(app) as client:
            exercise(client, {"Authorization": "Bearer " + i_key},
                     {"Authorization": "Bearer " + a_key})


if __name__ == "__main__":
    main()
