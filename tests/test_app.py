import pytest
from fastapi.testclient import TestClient
from app import create_app

I = {'Authorization':'Bearer '+'i'*32}
A = {'Authorization':'Bearer '+'a'*32}
EVENT = dict(event_id='evt-1',source='siem',observed_at='2026-12-01T10:00:00Z',asset='lab-host',category='credential_abuse',severity=4,criticality=5,confidence=90,ip='192.0.2.1')

@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(str(tmp_path/'test.db'),'i'*32,'a'*32))

def test_missing_config(tmp_path):
    with pytest.raises(RuntimeError):
        create_app(str(tmp_path/'test.db'),'short','short')

def test_auth(client):
    assert client.post('/alerts',json=EVENT).status_code == 401
    assert client.get('/cases',headers=I).status_code == 401
    assert client.post('/alerts',headers=A,json=EVENT).status_code == 401

def test_workflow(client):
    r=client.post('/alerts',headers=I,json=EVENT)
    assert r.status_code==200
    assert r.json()['score']==88
    cid=r.json()['case_id']
    assert client.post('/alerts',headers=I,json=EVENT).json()['duplicate']
    assert client.post('/alerts',headers=I,json={**EVENT,'severity':1}).status_code==409
    assert client.post('/alerts',headers=I,json={**EVENT,'event_id':'evt-2','source':'edr'}).json()['case_id']==cid
    assert len(client.get('/cases',headers=A).json())==1
    url=f'/cases/{cid}/decision'
    assert client.post(url,headers=I,json={'approve':True,'reason':'reviewed'}).status_code==401
    assert client.post(url,headers=A,json={'approve':True,'reason':'reviewed'}).json()['external_action_executed'] is False
    assert client.post(url,headers=A,json={'approve':True,'reason':'reviewed'}).status_code==409
    assert len(client.get('/audit',headers=A).json())==3

@pytest.mark.parametrize('change',[{'ip':'bad'},{'severity':6},{'confidence':-1},{'observed_at':'2026-12-01T10:00:00'},{'extra':'bad'}])
def test_validation(client,change):
    assert client.post('/alerts',headers=I,json={**EVENT,**change}).status_code==422


def test_case_details_are_analyst_only_and_isolated(client):
    assert client.get('/cases/404', headers=A).status_code == 404
    client.post('/alerts', headers=I, json=EVENT)
    other = dict(EVENT, event_id='evt-2', asset='different')
    client.post('/alerts', headers=I, json=other)
    assert client.get('/cases/1', headers=I).status_code == 401
    snapshot = client.get('/cases/1', headers=A).json()
    assert snapshot['event_count'] == len(snapshot['events']) == len(snapshot['audit']) == 1
    assert snapshot['events'][0]['asset'] == EVENT['asset']
    assert snapshot['audit'][0]['case_id'] == 1


@pytest.mark.parametrize('change', [
    {'approve': 'false'}, {'approve': 1}, {'reason': '       '}, {'expected_event_count': 0}
])
def test_strict_review_fields(client, change):
    client.post('/alerts', headers=I, json=EVENT)
    decision = {'approve': True, 'reason': 'reviewed', **change}
    assert client.post('/cases/1/decision', headers=A, json=decision).status_code == 422
    assert client.get('/cases/1', headers=A).json()['case']['status'] == 'pending'


def test_new_evidence_needs_fresh_review(client):
    client.post('/alerts', headers=I, json=EVENT)
    decision = {'approve': False, 'reason': 'benign fixture', 'expected_event_count': 1}
    client.post('/alerts', headers=I, json=dict(EVENT, event_id='evt-2'))
    assert client.post('/cases/1/decision', headers=A, json=decision).status_code == 409
    decision['expected_event_count'] = 2
    assert client.post('/cases/1/decision', headers=A, json=decision).json()['status'] == 'rejected'
    client.post('/alerts', headers=I, json=dict(EVENT, event_id='evt-3'))
    assert client.get('/cases/1', headers=A).json()['case']['status'] == 'pending'
