"""Send synthetic events to the local demo; no real integrations."""
import json
import os
import urllib.request


def call(path, role, data=None):
    req = urllib.request.Request('http://127.0.0.1:8000'+path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization':'Bearer '+os.environ['SOAR_'+role+'_KEY'],
                 'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.load(response)


if __name__ == '__main__':
    event = dict(event_id='demo-001', source='identity', observed_at='2026-12-01T10:00:00Z', asset='lab-host', category='credential_abuse', severity=4, criticality=5, confidence=90, ip='192.0.2.1')
    print(call('/alerts', 'INGEST', event))
    print(call('/cases', 'ANALYST'))
