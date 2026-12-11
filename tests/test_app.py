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
