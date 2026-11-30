"""Sprint II Pytest suite for Service 4: Threat Intelligence (Mohammad Nasrallah).

Layers:
* unit tests of the indicator validation rules (``validate_threat_value``) and the request
  models, using ``pytest.raises`` for every rejected input and boundary;
* API tests through FastAPI's TestClient against a throwaway database (``database`` fixture),
  covering success paths, business rules and every Sprint II status code;
* a query-plan test proving the Sprint II severity search uses its index.
"""
import sqlite3
import pytest
from pydantic import ValidationError
from app import threats
from app.sprint456_models import PREFIX, ThreatCreate, ThreatUpdate, validate_threat_value
from services.testing_support import assert_error, bearer, query_plan

URL = PREFIX + '/threats'


@pytest.fixture
def api(make_client):
    return make_client(threats.app)


@pytest.fixture
def indicator():
    """Factory for a valid indicator payload; tests override only the field under test."""
    def build(**changes):
        return {'threat_type': 'IP Address', 'threat_value': '198.51.100.24', 'description': 'C2 beaconing host',
                'severity': 'High', 'source': 'Internal detection'} | changes
    return build


@pytest.fixture
def stored(api, indicator):
    """Three stored indicators of different types, severities and sources."""
    rows = [indicator(),
            indicator(threat_type='Domain', threat_value='Malicious-Update.TEST.', severity='Critical', source='Threat feed'),
            indicator(threat_type='File Hash', threat_value='D41D8CD98F00B204E9800998ECF8427E', severity='Low',
                      source='Malware analysis')]
    return [api.post(URL, json=row, headers=bearer('admin')).json() for row in rows]


# ----------------------------------------------------------------------------- unit: validation rules

@pytest.mark.parametrize('threat_type, raw, canonical', [
    ('IP Address', '198.51.100.24', '198.51.100.24'),
    ('IP Address', '2001:DB8:0:0:0:0:0:F00D', '2001:db8::f00d'),        # IPv6 compressed and lower-cased
    ('Domain', 'Malicious-Update.TEST.', 'malicious-update.test'),       # trailing root dot removed
    ('File Hash', 'D41D8CD98F00B204E9800998ECF8427E', 'd41d8cd98f00b204e9800998ecf8427e'),
    ('Malware Signature', 'Trojan.Generic.KD.4471', 'Trojan.Generic.KD.4471'),  # free text kept verbatim
])
def test_indicators_are_stored_in_canonical_form(threat_type, raw, canonical):
    assert validate_threat_value(threat_type, raw) == canonical


@pytest.mark.parametrize('threat_type, value, message', [
    ('IP Address', '999.1.1.1', 'valid IPv4 or IPv6'),
    ('IP Address', '010.0.0.1', 'valid IPv4 or IPv6'),                  # leading zeros are ambiguous (octal)
    ('Domain', 'https://evil.test/path', 'bare domain'),
    ('Domain', 'localhost', 'valid domain'),                            # a single label is not a domain
    ('Domain', 'evil.123', 'valid domain'),                             # numeric top-level label
    ('File Hash', 'xyz', 'MD5, SHA-1, SHA-256 or SHA-512'),
])
def test_invalid_indicator_values_raise(threat_type, value, message):
    with pytest.raises(ValueError, match=message):
        validate_threat_value(threat_type, value)


@pytest.mark.parametrize('length, valid', [(31, False), (32, True), (33, False), (40, True), (64, True),
                                           (127, False), (128, True), (129, False)])
def test_hash_length_boundaries(length, valid):
    value = 'a' * length
    if valid:
        assert validate_threat_value('File Hash', value) == value
    else:
        with pytest.raises(ValueError):
            validate_threat_value('File Hash', value)


@pytest.mark.parametrize('label_length, valid', [(63, True), (64, False)])
def test_domain_label_length_boundary(label_length, valid):
    domain = 'a' * label_length + '.test'
    if valid:
        assert validate_threat_value('Domain', domain) == domain
    else:
        with pytest.raises(ValueError):
            validate_threat_value('Domain', domain)


def test_create_model_rejects_unknown_fields_and_blank_text(indicator):
    with pytest.raises(ValidationError, match='extra'):
        ThreatCreate(**indicator(confidence=90))
    with pytest.raises(ValidationError, match='at least 1 character'):
        ThreatCreate(**indicator(description='   '))


def test_update_model_requires_a_non_null_field():
    with pytest.raises(ValidationError, match='at least one non-null update field'):
        ThreatUpdate()
    with pytest.raises(ValidationError, match='at least one non-null update field'):
        ThreatUpdate(severity=None)
    assert ThreatUpdate(severity='Low').model_dump(exclude_unset=True) == {'severity': 'Low'}


# ----------------------------------------------------------------------------- API: success paths

def test_create_returns_201_and_the_canonical_record(api, indicator):
    response = api.post(URL, json=indicator(threat_type='Domain', threat_value='EVIL.test.'), headers=bearer('admin'))
    assert response.status_code == 201
    body = response.json()
    assert body['threat_value'] == 'evil.test' and body['id'] > 0 and body['created_at']


def test_list_paginates_in_id_order(api, stored):
    first = api.get(URL, params={'limit': 2}, headers=bearer('analyst')).json()
    second = api.get(URL, params={'limit': 2, 'offset': 2}, headers=bearer('analyst')).json()
    assert [t['id'] for t in first + second] == sorted(t['id'] for t in stored)


@pytest.mark.parametrize('limit, status', [(1, 200), (500, 200), (0, 400), (501, 400)])
def test_pagination_limit_boundaries(api, limit, status):
    assert api.get(URL, params={'limit': limit}, headers=bearer('admin')).status_code == status


def test_search_filters_combine_with_and(api, stored):
    by_severity = api.get(URL + '/search', params={'severity': 'Critical'}, headers=bearer('analyst')).json()
    assert [t['threat_value'] for t in by_severity] == ['malicious-update.test']
    combined = api.get(URL + '/search', params={'threat_type': 'IP Address', 'source': 'Threat feed'},
                       headers=bearer('analyst')).json()
    assert combined == []


def test_search_results_are_paginated(api, indicator):
    for n in range(5):
        api.post(URL, json=indicator(threat_value=f'203.0.113.{n}', severity='Critical'), headers=bearer('admin'))
    first = api.get(URL + '/search', params={'severity': 'Critical', 'limit': 2}, headers=bearer('admin')).json()
    rest = api.get(URL + '/search', params={'severity': 'Critical', 'limit': 2, 'offset': 2}, headers=bearer('admin')).json()
    assert len(first) == 2 and len(rest) == 2 and first[-1]['id'] < rest[0]['id']
    assert_error(api.get(URL + '/search', params={'limit': 501}, headers=bearer('admin')), 400)


def test_search_canonicalizes_a_complete_indicator(api, stored):
    found = api.get(URL + '/search', params={'threat_type': 'File Hash', 'threat_value': 'D41D8CD98F00B204E9800998ECF8427E'},
                    headers=bearer('admin')).json()
    assert len(found) == 1 and found[0]['threat_type'] == 'File Hash'


def test_update_changes_only_mutable_fields(api, stored):
    target = stored[0]
    response = api.put(f'{URL}/{target["id"]}', json={'severity': 'Critical', 'source': 'Analyst review'},
                       headers=bearer('admin'))
    assert response.status_code == 200
    assert response.json() | {'severity': target['severity'], 'source': target['source']} == target


def test_delete_then_retrieve_is_404(api, stored):
    target = stored[1]['id']
    assert api.delete(f'{URL}/{target}', headers=bearer('admin')).json() == {'message': 'Threat indicator deleted'}
    assert_error(api.get(f'{URL}/{target}', headers=bearer('admin')), 404, 'Threat not found')


# ----------------------------------------------------------------------------- API: status codes

def test_400_names_every_invalid_field(api, indicator):
    body = assert_error(api.post(URL, json=indicator(threat_value='999.1.1.1', severity='Catastrophic'),
                                 headers=bearer('admin')), 400, 'Invalid request')
    assert {e['field'] for e in body['errors']} >= {'severity'}


def test_400_for_missing_required_fields(api):
    body = assert_error(api.post(URL, json={'threat_type': 'Domain'}, headers=bearer('admin')), 400)
    assert {'threat_value', 'description', 'severity', 'source'} <= {e['field'] for e in body['errors']}


def test_400_for_malformed_json(api):
    response = api.post(URL, content=b'{"threat_type": "Domain",', headers=bearer('admin') | {'Content-Type': 'application/json'})
    assert_error(response, 400, 'Malformed JSON')


def test_400_when_trying_to_change_an_immutable_value(api, stored):
    assert_error(api.put(f'{URL}/{stored[0]["id"]}', json={'threat_value': '203.0.113.9'}, headers=bearer('admin')), 400)


@pytest.mark.parametrize('headers, message', [({}, 'Bearer token required'),
                                              ({'Authorization': 'Bearer forged-token'}, 'Invalid, expired token')])
def test_401_without_valid_credentials(api, headers, message):
    response = api.get(URL, headers=headers)
    assert_error(response, 401, message)
    assert response.headers['WWW-Authenticate'] == 'Bearer'


@pytest.mark.parametrize('role, method, path', [('analyst', 'post', ''), ('employee', 'get', ''),
                                                ('auditor', 'get', '/search'), ('auditor', 'delete', '/1')])
def test_403_when_role_is_not_permitted(api, indicator, role, method, path):
    kwargs = {'json': indicator()} if method == 'post' else {}
    assert_error(getattr(api, method)(URL + path, headers=bearer(role), **kwargs), 403, 'Role does not permit')


def test_404_for_missing_record_and_unknown_route(api):
    assert_error(api.get(URL + '/424242', headers=bearer('admin')), 404, 'Threat not found')
    assert_error(api.get(PREFIX + '/no-such-route', headers=bearer('admin')), 404, 'does not exist')


def test_405_for_an_unsupported_method(api):
    assert_error(api.patch(URL + '/1', json={}, headers=bearer('admin')), 405, 'PATCH is not allowed')


def test_409_for_duplicate_indicator_even_when_written_differently(api, indicator):
    api.post(URL, json=indicator(threat_type='Domain', threat_value='evil.test'), headers=bearer('admin'))
    duplicate = api.post(URL, json=indicator(threat_type='Domain', threat_value='EVIL.TEST.'), headers=bearer('admin'))
    assert_error(duplicate, 409, 'constraint conflict')


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('secret path C:/data/security.sqlite3 and SQL text')
    monkeypatch.setattr(threats, 'get_record', broken)
    body = assert_error(api.get(URL + '/1', headers=bearer('admin')), 500, 'unexpected error')
    assert 'secret' not in str(body) and 'sqlite3' not in str(body) and 'Traceback' not in str(body)


def test_503_when_the_database_is_locked(api, indicator, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(threats, 'connect', locked)
    response = api.post(URL, json=indicator(), headers=bearer('admin'))
    assert_error(response, 503, 'temporarily unavailable')
    assert response.headers['Retry-After'] == '5' and response.json()['dependency'] == 'database'


def test_non_transient_database_errors_are_500_not_503(api, monkeypatch):
    def bad_sql():
        raise sqlite3.OperationalError('no such column: thret_value')
    monkeypatch.setattr(threats, 'connect', bad_sql)
    body = assert_error(api.get(URL + '/1', headers=bearer('admin')), 500)
    assert 'thret_value' not in str(body)


def test_client_supplied_request_id_is_echoed_when_safe(api):
    response = api.get(URL + '/999', headers=bearer('admin') | {'X-Request-ID': 'trace-42'})
    assert response.json()['request_id'] == 'trace-42'
    unsafe = api.get(URL + '/999', headers=bearer('admin') | {'X-Request-ID': '<script>'})
    assert unsafe.json()['request_id'] != '<script>'


# ----------------------------------------------------------------------------- Sprint II indexing

def test_exact_match_finds_only_the_indicator_in_any_spelling(api, stored, indicator):
    api.post(URL, json=indicator(threat_value='198.51.100.240'), headers=bearer('admin'))
    contains = api.get(URL + '/search', params={'threat_value': '198.51.100.24'}, headers=bearer('admin')).json()
    exact = api.get(URL + '/search', params={'threat_value': '198.51.100.24', 'match': 'exact'}, headers=bearer('admin')).json()
    assert len(contains) == 2 and [t['threat_value'] for t in exact] == ['198.51.100.24']
    upper = api.get(URL + '/search', params={'threat_value': 'D41D8CD98F00B204E9800998ECF8427E', 'match': 'exact'},
                    headers=bearer('admin')).json()
    assert [t['threat_type'] for t in upper] == ['File Hash']
    assert_error(api.get(URL + '/search', params={'threat_value': 'x', 'match': 'fuzzy'}, headers=bearer('admin')), 400)


def test_exact_match_uses_the_value_index(database):
    plan = query_plan('SELECT * FROM threats WHERE threat_value IN (?,?) ORDER BY id LIMIT ? OFFSET ?', ('a', 'b', 100, 0))
    assert 'USING INDEX threats_by_value' in plan and 'SCAN threats' not in plan


@pytest.mark.parametrize('index', ['threats_by_severity', 'threats_by_source'])
def test_rejected_low_cardinality_indexes_are_absent(database, index):
    from app import db
    with db.connect() as conn:
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (index,)).fetchone() is None
