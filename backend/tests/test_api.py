from fastapi.testclient import TestClient
from main import app
import hashlib
import os
import pytest


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    old_data_dir = os.environ.get("RED_OWL_DATA_DIR")
    os.environ["RED_OWL_DATA_DIR"] = str(tmp_path_factory.mktemp("red-owl-test"))
    try:
        with TestClient(app) as api:
            response = api.post(
                "/api/auth/setup",
                json={"username": "test-user", "password": "test-password-long-enough"},
            )
            assert response.status_code == 200
            yield api
    finally:
        if old_data_dir is None:
            os.environ.pop("RED_OWL_DATA_DIR", None)
        else:
            os.environ["RED_OWL_DATA_DIR"] = old_data_dir

def test_health_declares_local_storage_and_no_external_queries(client):
    r=client.get('/api/health')
    assert r.status_code==200
    assert r.json()['storage']=='local-sqlite'
    assert r.json()['external_queries'] is False

def test_json_recursive_provenance_and_hash(client):
    data=b'{"events":[{"source":{"ip":"192.0.2.4"},"link":"https://example.org/path"}]}'
    r=client.post('/api/analyze',files={'file':('sample.json',data,'application/json')})
    assert r.status_code==200
    result=r.json()
    assert result['evidence']['sha256']==hashlib.sha256(data).hexdigest()
    assert any(x['value']=='192.0.2.4' and x['source']=='data.events[0].source.ip' for x in result['indicators']['ipv4'])
    assert any(x['value']=='https://example.org/path' for x in result['indicators']['urls'])
    assert result['suggested_sources']['urls']==['URLScan.io','VirusTotal','PhishTank']

def test_eml_extracts_headers_auth_urls_and_attachment_metadata(client):
    eml=(b'From: Sender <sender@example.net>\r\nTo: analyst@example.org\r\nSubject: Retained package\r\nDate: Wed, 21 Apr 2021 18:41:03 -0700\r\nAuthentication-Results: mx.example; spf=pass; dkim=fail; dmarc=pass\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="x"\r\n\r\n--x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nTrack at https://example.net/track\r\n--x\r\nContent-Type: application/octet-stream; name="note.bin"\r\nContent-Disposition: attachment; filename="note.bin"\r\nContent-Transfer-Encoding: base64\r\n\r\ndGVzdA==\r\n--x--\r\n')
    r=client.post('/api/analyze',files={'file':('mail.eml',eml,'message/rfc822')})
    assert r.status_code==200
    result=r.json()
    assert result['attachments'][0]['sha256']==hashlib.sha256(b'test').hexdigest()
    assert result['attachments'][0]['executed'] is False
    assert {x['mechanism']:x['result'] for x in result['authentication']}=={'spf':'pass','dkim':'fail','dmarc':'pass'}
    assert any(x['value']=='https://example.net/track' for x in result['indicators']['urls'])
    assert result['timeline'][0]['utc']=='2021-04-22T01:41:03Z'

def test_rejects_bad_extension_invalid_json_and_oversized_file(client):
    assert client.post('/api/analyze',files={'file':('bad.txt',b'x','text/plain')}).status_code==415
    assert client.post('/api/analyze',files={'file':('bad.json',b'{','application/json')}).status_code==400
    from analyzer import MAX_UPLOAD_BYTES
    assert client.post('/api/analyze',files={'file':('large.json',b' '* (MAX_UPLOAD_BYTES+1),'application/json')}).status_code==413

def test_json_temporal_field_preserves_original_and_derives_utc(client):
    data=b'{"created_at":"2025-03-01T10:00:00-03:00","other":"value"}'
    r=client.post('/api/analyze',files={'file':('events.json',data,'application/json')})
    assert r.status_code==200
    event=next(x for x in r.json()['timeline'] if x['event']=='created_at')
    assert event['original']=='2025-03-01T10:00:00-03:00'
    assert event['utc']=='2025-03-01T13:00:00Z'
    assert event['classification']=='derived'

def test_json_with_malformed_ipv6_url_is_processed_without_crashing(client):
    data=b'{"url":"https://[2001:db8::1/path","valid_url":"https://[2001:db8::2]/path"}'
    r=client.post('/api/analyze',files={'file':('ipv6.json',data,'application/json')})
    assert r.status_code==200
    result=r.json()
    assert any(x['value']=='https://[2001:db8::1/path' for x in result['indicators']['urls'])
    assert any(x['value']=='https://[2001:db8::2]/path' for x in result['indicators']['urls'])

def test_eml_html_references_are_extracted_without_script_text(client):
    eml=(b'From: sender@example.net\r\nSubject: HTML\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><a href="https://external.example/track">Track</a><script>fetch("https://script.example/ping")</script></body></html>')
    r=client.post('/api/analyze',files={'file':('html.eml',eml,'message/rfc822')})
    assert r.status_code==200
    values={x['value'] for x in r.json()['indicators']['urls']}
    assert 'https://external.example/track' in values
    assert 'https://script.example/ping' not in values
    assert any('não as abriu' in a['detail'] for a in r.json()['alerts'])

def test_json_named_eml_is_rejected_as_malformed_email(client):
    r=client.post('/api/analyze',files={'file':('misnamed.eml',b'{"key":"value"}','message/rfc822')})
    assert r.status_code==400

