import json

import pytest

from powerdnsadmin.lib.dc_ownership import (
    take_dc_comments,
    DC_COMMENT_ACCOUNT, add_dc_comments_to_payload, build_dc_comment,
    canonical_content, parse_dc_comment, prune_dc_comment, record_id,
    split_dc_comment, zone_ownership,
)

OWNER = [{'id': 'i1', 'providerId': 'p.example', 'serviceId': 's', 'host': '',
          'essential': 'Always'}]


@pytest.mark.parametrize('rtype, content, expected', [
    ('AAAA', '2001:DB8:0:0::1', '2001:db8::1'),
    ('TXT', '"a"   "b"', '"a" "b"'),
    ('MX', '10 mail.example.net', '10 mail.example.net.'),
    ('CNAME', 'Target.Example.NET.', 'Target.Example.NET.'),
    ('TYPE65301', 'not parseable', 'not parseable'),
])
def test_canonical_content(rtype, content, expected):
    assert canonical_content(rtype, content) == expected


def test_record_id_is_short_and_matches_the_stored_form():
    rr_id = record_id('www.example.org.', 'AAAA', '2001:db8::1')
    assert len(rr_id) == 12
    assert rr_id == record_id('WWW.example.org', 'aaaa', '2001:DB8:0:0::1')
    assert rr_id != record_id('www.example.org.', 'AAAA', '2001:db8::2')
    assert rr_id != record_id('ww2.example.org.', 'AAAA', '2001:db8::1')
    assert len(record_id('example.org.', 'TXT', '"' + 'x' * 5000 + '"')) == 12


def test_split_dc_comment_hides_the_ownership_comment():
    rrset = {'comments': [
        {'content': 'user', 'account': ''},
        {'content': '{"v":1}', 'account': DC_COMMENT_ACCOUNT},
    ]}
    split_dc_comment(rrset)
    assert rrset == {'comments': [{'content': 'user', 'account': ''}],
                     '_dc_comment': '{"v":1}'}
    other = {'comments': [{'content': 'user', 'account': ''}]}
    assert split_dc_comment(dict(other)) == other


@pytest.mark.parametrize('content', [None, '', 'not json', '[]', '{"v":2,"records":{}}',
                                     '{"v":1,"records":[]}'])
def test_parse_dc_comment_ignores_unreadable_content(content):
    assert parse_dc_comment(content) == {}


def test_build_and_parse_dc_comment():
    content = build_dc_comment({'b': OWNER, 'a': OWNER, 'c': None, 'd': []})
    assert json.loads(content) == {'v': 1, 'records': {'a': OWNER, 'b': OWNER}}
    assert parse_dc_comment(content) == {'a': OWNER, 'b': OWNER}
    assert build_dc_comment({'c': None}) is None
    assert zone_ownership([{'_dc_comment': content}, {'comments': []}]) == {
        'a': OWNER, 'b': OWNER}


def test_prune_dc_comment_keeps_only_remaining_records():
    kept = record_id('www.example.org.', 'A', '192.0.2.1')
    gone = record_id('www.example.org.', 'A', '192.0.2.2')
    content = build_dc_comment({kept: OWNER, gone: OWNER})
    records = [{'content': '192.0.2.1', 'disabled': False},
               {'content': '192.0.2.3', 'disabled': False}]
    assert parse_dc_comment(prune_dc_comment(
        content, 'www.example.org.', 'A', records)) == {kept: OWNER}
    assert prune_dc_comment(content, 'www.example.org.', 'A', records[1:]) is None


def rrset(name, changetype='REPLACE', comments=None, records=('192.0.2.1',)):
    return {'name': name, 'type': 'A', 'ttl': 300, 'changetype': changetype,
            'records': [{'content': c, 'disabled': False} for c in records],
            'comments': list(comments or [])}


def test_add_dc_comments_to_payload():
    owned = record_id('a.example.org.', 'A', '192.0.2.1')
    current_a = build_dc_comment({owned: OWNER})
    user = {'content': 'user', 'account': ''}
    current = {
        ('a.example.org.', 'A'): {'dc': current_a, 'comments': [user]},
        ('b.example.org.', 'A'): {'dc': None, 'comments': [user]},
        ('c.example.org.', 'A'): {'dc': current_a, 'comments': []},
        ('d.example.org.', 'A'): {'dc': current_a, 'comments': []},
        ('e.example.org.', 'A'): {'dc': current_a, 'comments': []},
    }
    new_b = build_dc_comment({record_id('b.example.org.', 'A', '192.0.2.1'): OWNER})
    payload = {'rrsets': [
        rrset('a.example.org.', comments=[user]),          # kept: current comment
        rrset('c.example.org.', records=['192.0.2.9']),    # changed by hand: pruned
        {'name': 'e.example.org.', 'type': 'A', 'changetype': 'DELETE'},
        rrset('n.example.org.'),                           # new, no comment
    ]}
    overrides = {
        ('b.example.org.', 'A'): new_b,         # not in payload: comments-only REPLACE
        ('d.example.org.', 'A'): current_a,     # unchanged: nothing to do
        ('e.example.org.', 'A'): None,          # deleted: nothing to do
        ('x.example.org.', 'A'): new_b,         # not in the zone: nothing to do
    }

    add_dc_comments_to_payload(payload, current, overrides)

    dc = {'content': current_a, 'account': DC_COMMENT_ACCOUNT}
    assert payload['rrsets'][0]['comments'] == [user, dc]
    assert payload['rrsets'][1]['comments'] == []
    assert 'comments' not in payload['rrsets'][2]
    assert payload['rrsets'][3]['comments'] == []
    assert payload['rrsets'][4:] == [{
        'name': 'b.example.org.', 'type': 'A', 'changetype': 'REPLACE',
        'comments': [user, {'content': new_b, 'account': DC_COMMENT_ACCOUNT}],
    }]


def test_add_dc_comments_to_payload_override_replaces_comment():
    current = {('a.example.org.', 'A'): {'dc': 'old', 'comments': []}}
    payload = {'rrsets': [rrset('a.example.org.')]}
    add_dc_comments_to_payload(payload, current, {('a.example.org.', 'A'): None})
    assert payload['rrsets'][0]['comments'] == []
    add_dc_comments_to_payload(payload, current, {('a.example.org.', 'A'): 'new'})
    assert payload['rrsets'][0]['comments'] == [
        {'content': 'new', 'account': DC_COMMENT_ACCOUNT}]


def test_take_dc_comments_moves_them_out_of_the_rrsets():
    rrsets = [
        {'name': 'a.example.', 'type': 'A', '_dc_comment': '{"v":1}',
         'comments': [{'content': 'note', 'account': ''}, {'content': '', 'account': ''}]},
        {'name': 'b.example.', 'type': 'TXT', 'comments': []},
    ]
    assert take_dc_comments(rrsets) == {
        ('a.example.', 'A'): {'dc': '{"v":1}', 'comments': [{'content': 'note', 'account': ''}]},
        ('b.example.', 'TXT'): {'dc': None, 'comments': []},
    }
    assert '_dc_comment' not in rrsets[0]
