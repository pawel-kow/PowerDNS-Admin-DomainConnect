import pytest
from domainconnectzone.v2 import DomainConnect

from powerdnsadmin.lib.dc_utils import (
    apply_result_to_lists, apply_result_to_pdns_format, encode_txt_data,
    strip_query_param, transform_record_to_dc_format,
    transform_record_to_pdns_format,
)
from powerdnsadmin.lib.dc_ownership import record_id
from powerdnsadmin.models import RecordEntry

DOMAIN = 'example.com'


@pytest.fixture(autouse=True)
def app_context(app):
    with app.app_context():
        yield


def entry(name, type_, data, ttl=3600):
    return RecordEntry(name=name, type=type_, status='Active', ttl=ttl,
                       data=data, comment='', is_allowed_edit=True)


@pytest.mark.parametrize('record, expected', [
    (entry('example.com', 'A', '192.0.2.1'),
     {'type': 'A', 'name': '@', 'ttl': 3600, 'data': '192.0.2.1'}),
    (entry('www.example.com', 'CNAME', 'target.example.net.'),
     {'type': 'CNAME', 'name': 'www', 'ttl': 3600, 'data': 'target.example.net'}),
    (entry('wwwexample.com', 'A', '192.0.2.1'),
     {'type': 'A', 'name': 'wwwexample.com', 'ttl': 3600, 'data': '192.0.2.1'}),
    (entry('example.com', 'MX', '10 mail-1.example.net.'),
     {'type': 'MX', 'name': '@', 'ttl': 3600, 'priority': 10,
      'data': 'mail-1.example.net'}),
    (entry('_sip._tcp.voip.example.com', 'SRV', '10 20 443 sip.example.net.'),
     {'type': 'SRV', 'name': 'voip', 'ttl': 3600, 'priority': 10, 'weight': 20,
      'port': 443, 'data': 'sip.example.net', 'service': '_sip',
      'protocol': 'tcp'}),
    (entry('_sip._TLS.example.com', 'SRV', '0 0 0 .'),
     {'type': 'SRV', 'name': '@', 'ttl': 3600, 'priority': 0, 'weight': 0,
      'port': 0, 'data': '.', 'service': '_sip', 'protocol': 'tls'}),
    (entry('example.com', 'TXT', '"v=DKIM1; k=rsa" "abc\\"\\059"'),
     {'type': 'TXT', 'name': '@', 'ttl': 3600, 'data': 'v=DKIM1; k=rsaabc";'}),
    (entry('example.com', 'TYPE65301', 'https://example.net'),
     {'type': 'REDIR301', 'name': '@', 'ttl': 3600,
      'data': 'https://example.net'}),
])
def test_transform_record_to_dc_format(record, expected):
    result = transform_record_to_dc_format(DOMAIN, record)
    assert result.pop('id') == record_id(record.name, record.type, record.data)
    assert result == expected


def test_transform_record_to_dc_format_adds_ownership():
    record = entry('www.example.com', 'A', '192.0.2.1')
    owner = [{'id': 'i1', 'providerId': 'p.example'}]
    rr_id = record_id('www.example.com.', 'A', '192.0.2.1')
    assert transform_record_to_dc_format(DOMAIN, record, {rr_id: owner})['_dc2'] == owner
    assert '_dc2' not in transform_record_to_dc_format(DOMAIN, record, {'other': owner})


def test_encode_txt_data_quotes_escapes_and_splits():
    assert encode_txt_data('hello') == '"hello"'
    assert encode_txt_data('') == '""'
    assert encode_txt_data('a "b" \\c') == '"a \\"b\\" \\\\c"'
    assert encode_txt_data('ü') == '"\\195\\188"'
    assert encode_txt_data('x' * 300) == f'"{"x" * 255}" "{"x" * 45}"'


@pytest.mark.parametrize('record, fqdn, expected', [
    ({'type': 'TXT', 'name': '@', 'data': 'say "hi"', 'ttl': 60}, False,
     {'type': 'TXT', 'name': '@', 'data': '"say \\"hi\\""', 'ttl': 60}),
    ({'type': 'SRV', 'name': '@', 'service': '_sip', 'protocol': 'tcp',
      'priority': 1, 'weight': 2, 'port': 3, 'data': 'sip.example.net', 'ttl': 60},
     False,
     {'type': 'SRV', 'name': '_sip._tcp', 'data': '1 2 3 sip.example.net', 'ttl': 60}),
    ({'type': 'SRV', 'name': 'voip', 'service': '_sip', 'protocol': 'tcp',
      'priority': 1, 'weight': 2, 'port': 3, 'data': 'sip.example.net', 'ttl': 60},
     True,
     {'type': 'SRV', 'name': '_sip._tcp.voip.example.com.',
      'data': '1 2 3 sip.example.net', 'ttl': 60}),
    ({'type': 'MX', 'name': '', 'priority': 10, 'data': 'bücher.example', 'ttl': 60},
     True,
     {'type': 'MX', 'name': 'example.com.', 'data': '10 xn--bcher-kva.example',
      'ttl': 60}),
    ({'type': 'REDIR302', 'name': 'www', 'data': 'https://example.net', 'ttl': 60},
     False,
     {'type': 'TYPE65302', 'name': 'www', 'data': 'https://example.net', 'ttl': 60}),
])
def test_transform_record_to_pdns_format(record, fqdn, expected):
    assert transform_record_to_pdns_format(DOMAIN, record, fqdn) == expected


def test_txt_roundtrip():
    text = 'v=spf1 include:example.net ~all; "quoted" \\ ü' + 'x' * 300
    pdns = transform_record_to_pdns_format(
        DOMAIN, {'type': 'TXT', 'name': '@', 'data': text, 'ttl': 60})
    back = transform_record_to_dc_format(DOMAIN, entry(DOMAIN, 'TXT', pdns['data']))
    assert back['data'] == text


@pytest.mark.parametrize('query_string, expected', [
    ('domain=a.com&_csrf=x&ip=1&sig=s%2B&key=k', 'domain=a.com&ip=1&sig=s%2B&key=k'),
    ('_csrf=x', ''),
    ('domain=a.com&_csrfx=1', 'domain=a.com&_csrfx=1'),
])
def test_strip_query_param(query_string, expected):
    assert strip_query_param(query_string, '_csrf') == expected


def test_apply_result_lists_skip_ownership_only_changes():
    template = {
        'providerId': 'exampleprovider.test', 'serviceId': 'website',
        'records': [
            {'type': 'TXT', 'host': '@', 'data': 'keep', 'ttl': 300},
            {'type': 'MX', 'host': '@', 'pointsTo': 'mail.example.net',
             'priority': 10, 'ttl': 600},
        ],
    }
    zone = [
        {'type': 'TXT', 'name': '@', 'data': 'keep', 'ttl': 300},
        {'type': 'MX', 'name': '@', 'data': 'old.example.net', 'priority': 5,
         'ttl': 600},
    ]
    result = DomainConnect(template=template).apply_template(
        zone, DOMAIN, '', {}, multi_aware=True)

    added, deleted, final = apply_result_to_lists(result)
    assert [r['data'] for r in added] == ['mail.example.net']
    assert [r['data'] for r in deleted] == ['old.example.net']
    assert sorted(r['data'] for r in final) == ['keep', 'mail.example.net']

    # The MX replacement is a change, as the library reports it; the TXT
    # record whose ownership only changed is not
    changes = apply_result_to_pdns_format(DOMAIN, result)
    assert changes.created == []
    assert changes.deleted == []
    assert changes.changed == [(
        {'type': 'MX', 'name': '@', 'ttl': 600, 'data': '5 old.example.net'},
        {'type': 'MX', 'name': '@', 'ttl': 600, 'data': '10 mail.example.net'},
    )]
    assert sorted(r['data'] for r in changes.final) == ['"keep"', '10 mail.example.net']
