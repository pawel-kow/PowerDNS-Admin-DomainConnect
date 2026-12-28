"""The zone editor hook of Domain Connect (records added and removed by hand)."""
from unittest.mock import patch

import pytest
from domainconnectzone.exceptions import InvalidData

from powerdnsadmin.lib.dc_ownership import record_id
from powerdnsadmin.lib.dc_utils import dc_records_to_save
from powerdnsadmin.routes import domainconnect

DOMAIN = 'example.com'


@pytest.fixture(autouse=True)
def app_context(app, initial_data):
    with app.app_context():
        yield


def submitted(name, rtype, data, ttl='3600', status='Active', comment=''):
    return {'record_name': name, 'record_type': rtype, 'record_status': status,
            'record_ttl': ttl, 'record_data': data, 'record_comment': comment}


def test_records_to_save_keep_what_the_editor_submitted():
    www = submitted('www', 'A', '192.0.2.1', ttl='300', status='Disabled', comment='mine')
    spf = submitted('@', 'TXT', '"v=spf1 include:a.example include:b.example -all"',
                    ttl='900', comment='spf')
    gone = submitted('mail', 'A', '192.0.2.2')
    by_id = {
        record_id(f'www.{DOMAIN}', 'A', '192.0.2.1'): www,
        record_id(DOMAIN, 'TXT', spf['record_data']): spf,
        record_id(f'mail.{DOMAIN}', 'A', '192.0.2.2'): gone,
    }
    final = [
        # as submitted, its TTL in the zone-record model does not matter
        {'type': 'A', 'name': 'www', 'ttl': 3600, 'data': '192.0.2.1',
         'id': record_id(f'www.{DOMAIN}', 'A', '192.0.2.1')},
        # changed by the library: the SPF record without a removed rule
        {'type': 'TXT', 'name': '@', 'ttl': 900, 'data': 'v=spf1 include:a.example -all',
         'id': record_id(DOMAIN, 'TXT', spf['record_data'])},
    ]
    assert dc_records_to_save(DOMAIN, final, by_id) == [
        www,
        submitted('@', 'TXT', '"v=spf1 include:a.example -all"', ttl='900', comment='spf'),
    ]


def test_the_editor_hook_saves_as_submitted_without_tracking(app, monkeypatch):
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', False)
    records = [submitted('www', 'A', '192.0.2.1')]
    with patch.object(domainconnect, '_zone_with_ownership') as zone:
        assert domainconnect.dc_record_edit(DOMAIN, records, {'_dc_cascade': True}) == \
            (records, None)
    zone.assert_not_called()


def test_the_editor_hook_saves_as_submitted_if_the_library_cannot_edit_the_zone():
    records = [submitted('www', 'A', '192.0.2.1')]
    with patch.object(domainconnect, '_hand_edit', side_effect=InvalidData('bad')):
        assert domainconnect.dc_record_edit(DOMAIN, records, {}) == (records, None)


@pytest.mark.parametrize('jdata, cascade', [({}, False), ({'_dc_cascade': False}, False),
                                            ({'_dc_cascade': True}, True)])
def test_the_editor_hook_removes_templates_only_if_asked(jdata, cascade):
    records = [submitted('www', 'A', '192.0.2.1')]
    with patch.object(domainconnect, '_hand_edit', return_value=(None, None)) as edit:
        assert domainconnect.dc_record_edit(DOMAIN, records, jdata) == (records, None)
    edit.assert_called_once_with(DOMAIN, records, cascade)


def test_hand_edit_passes_removed_and_added_records_to_the_library(app, monkeypatch):
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', True)
    owner = [{'id': 'i1', 'providerId': 'p', 'serviceId': 's', 'host': '',
              'essential': 'Always'}]
    a_id = record_id(DOMAIN, 'A', '192.0.2.1')
    current = [{'type': 'A', 'name': '@', 'ttl': 3600, 'data': '192.0.2.1', 'id': a_id,
                '_dc2': owner},
               {'type': 'NS', 'name': '@', 'ttl': 3600, 'data': 'ns1.example.org',
                'id': record_id(DOMAIN, 'NS', 'ns1.example.org.')}]
    records = [submitted('@', 'NS', 'ns1.example.org.'), submitted('www', 'A', '192.0.2.9')]
    with patch.object(domainconnect, '_zone_with_ownership',
                      return_value=([], {a_id: owner}, current)), \
            patch.object(domainconnect, 'edit_records') as edit:
        result, by_id = domainconnect._hand_edit(DOMAIN, records, True)
    edit.assert_called_once_with(
        current, remove=[a_id],
        add=[{'type': 'A', 'name': 'www', 'ttl': 3600, 'data': '192.0.2.9'}],
        cascade=True, conflicts='none')
    assert result is edit.return_value
    assert by_id[record_id(f'www.{DOMAIN}', 'A', '192.0.2.9')] is records[1]
