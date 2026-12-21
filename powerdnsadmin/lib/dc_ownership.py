"""Domain Connect template tracking: the ``_dc2`` ownership metadata of records,
stored in PowerDNS RRset comments.

PowerDNS comments belong to an RRset, not to a record, and are not returned in
any particular order. The ownership of the records of an RRset is therefore
kept in one comment of that RRset, with the account :data:`DC_COMMENT_ACCOUNT`
and the content ``{"v": 1, "records": {"<record id>": [<_dc2 entries>]}}``.

PowerDNS has no record ids. :func:`record_id` derives one from the owner name,
type and content of the record: a short hash, so that the comment stays small
however long the record content is.
"""
import json
import hashlib
from base64 import urlsafe_b64encode

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype

DC_COMMENT_ACCOUNT = 'domainconnect'
DC_COMMENT_VERSION = 1


def canonical_content(rtype, content):
    """Return the record content in the form PowerDNS stores it.

    PowerDNS rewrites some content when it is saved (e.g. ``2001:DB8:0:0::1``
    becomes ``2001:db8::1``, ``"a"   "b"`` becomes ``"a" "b"``). The content
    is parsed and printed by dnspython, which gives the same form whether it
    is read back from PowerDNS or computed before it is written. Names are
    made absolute; content that dnspython cannot parse is used as it is.
    """
    content = content.strip()
    try:
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype),
                                    content, origin=dns.name.root, relativize=False)
        return rdata.to_text()
    except Exception:
        return content


def record_id(name, rtype, content):
    """A short id of a PowerDNS record (12 characters, 72 bits).

    :param name: the owner name, with or without the trailing dot
    :param rtype: the PowerDNS record type, e.g. ``A`` or ``TYPE65301``
    :param content: the record content in PowerDNS format
    """
    name = name.rstrip('.').lower() + '.'
    rtype = rtype.upper()
    key = f'{name}/{rtype}/{canonical_content(rtype, content)}'
    return urlsafe_b64encode(hashlib.sha256(key.encode('utf-8')).digest()[:9]).decode('ascii')


def split_dc_comment(rrset):
    """Move the Domain Connect comment of an RRset from ``comments`` to
    ``_dc_comment`` (its content), so that it is not shown or edited as a
    record comment. Returns the rrset."""
    comments = rrset.get('comments') or []
    dc = [c for c in comments if c.get('account') == DC_COMMENT_ACCOUNT]
    if dc:
        rrset['comments'] = [c for c in comments if c.get('account') != DC_COMMENT_ACCOUNT]
        rrset['_dc_comment'] = dc[0].get('content', '')
    return rrset


def parse_dc_comment(content):
    """Return the ``{record id: _dc2}`` map of a Domain Connect comment, or an
    empty dict if there is none or it cannot be read."""
    if not content:
        return {}
    try:
        data = json.loads(content)
    except ValueError:
        return {}
    if not isinstance(data, dict) or data.get('v') != DC_COMMENT_VERSION:
        return {}
    records = data.get('records')
    if not isinstance(records, dict):
        return {}
    return {k: v for k, v in records.items() if isinstance(v, list) and v}


def build_dc_comment(ownership):
    """Return the content of a Domain Connect comment for a ``{record id:
    _dc2}`` map, or None if no record has ownership entries."""
    records = {k: v for k, v in sorted(ownership.items()) if v}
    if not records:
        return None
    return json.dumps({'v': DC_COMMENT_VERSION, 'records': records},
                      separators=(',', ':'), sort_keys=True)


def zone_ownership(rrsets):
    """Return the ``{record id: _dc2}`` map of a whole zone, from rrsets as
    returned by ``Record.get_rrsets``."""
    ownership = {}
    for rrset in rrsets:
        ownership.update(parse_dc_comment(rrset.get('_dc_comment')))
    return ownership


def prune_dc_comment(content, name, rtype, records):
    """Keep only the entries of a Domain Connect comment whose record is still
    in ``records`` (PowerDNS API record dicts with ``content``): a record that
    was changed or removed by hand loses its ownership."""
    ownership = parse_dc_comment(content)
    if not ownership:
        return None
    ids = {record_id(name, rtype, r['content']) for r in records or []}
    return build_dc_comment({k: v for k, v in ownership.items() if k in ids})


def dc_comment(content):
    return {'content': content, 'account': DC_COMMENT_ACCOUNT}


def take_dc_comments(rrsets):
    """Remove the Domain Connect comments (``_dc_comment``, see
    split_dc_comment) from ``rrsets`` and return ``{(name, type): {'dc':
    content or None, 'comments': [the rrset's non-empty comments]}}``, the
    ``current`` argument of add_dc_comments_to_payload."""
    current = {}
    for r in rrsets:
        current[(r['name'], r['type'])] = {
            'dc': r.pop('_dc_comment', None),
            'comments': [c for c in r['comments'] if c.get('content')],
        }
    return current


def add_dc_comments_to_payload(payload, current, overrides=None):
    """Put the Domain Connect comments into an API PATCH payload.

    Each REPLACE rrset gets the comment from ``overrides`` if it has an entry
    for it (None: no comment), otherwise its current comment, pruned to the
    records it keeps. An rrset in ``overrides`` that is not in the payload but
    exists, and whose comment changes, gets a REPLACE of its comments only
    (with its other comments, which a REPLACE of comments would remove).

    :param payload: ``{'rrsets': [...]}``, changed in place and returned
    :param current: ``{(name, type): {'dc': content or None, 'comments': [...]}}``
        for the rrsets currently in the zone
    :param overrides: ``{(name, type): content or None}`` or None
    """
    overrides = overrides or {}
    seen = set()
    for rrset in payload['rrsets']:
        key = (rrset['name'], rrset['type'])
        seen.add(key)
        if rrset.get('changetype') != 'REPLACE':
            continue
        if key in overrides:
            content = overrides[key]
        elif key in current:
            content = prune_dc_comment(current[key]['dc'], rrset['name'], rrset['type'],
                                       rrset.get('records'))
        else:
            content = None
        if content:
            rrset['comments'] = list(rrset.get('comments') or []) + [dc_comment(content)]
    for key, content in overrides.items():
        if key in seen or key not in current or current[key]['dc'] == content:
            continue
        payload['rrsets'].append({
            'name': key[0],
            'type': key[1],
            'changetype': 'REPLACE',
            'comments': list(current[key]['comments']) + ([dc_comment(content)] if content else []),
        })
    return payload
