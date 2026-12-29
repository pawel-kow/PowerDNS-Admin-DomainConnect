import re
import gzip
import hmac
import hashlib
import traceback
from base64 import b64encode, b64decode, urlsafe_b64encode, urlsafe_b64decode
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from flask import (
    jsonify, current_app
)

from ..models import (
    Record, History
)

from .utils import (
    pretty_domain_name, to_idna
)
from .dc_ownership import record_id, build_dc_comment
from .dc_version import read_release_version
from domainconnectzone import InvalidData
from domainconnectzone.txtutil import parse_txt_data
import json
from collections import namedtuple
import urllib.parse as urlparse
from urllib.parse import urlencode, quote

class DomainConnectApplyException(Exception):
    pass

# Record types whose data is a domain name. PowerDNS returns it with a trailing
# dot; the Domain Connect zone-record model holds it without one.
_DC_NAME_DATA_TYPES = ('CNAME', 'NS', 'PTR')


def convert_record_name_to_relative(domain_name, record):
    if record == domain_name:
        return "@"
    elif record.endswith('.' + domain_name):
        return record[0:len(record) - len(domain_name) - 1]
    else:
        return record


def _strip_dot(name):
    return name[:-1] if name.endswith('.') and name != '.' else name


def transform_record_to_dc_format(domain, record, ownership=None):
    """Convert a RecordEntry to the zone-record model of domainconnectzone.v2.

    TXT data becomes the decoded text (character-strings joined, no quotes or
    escapes), domain names in data lose their trailing dot, and MX/SRV numbers
    become ints. SRV records get ``service`` with and ``protocol`` without the
    leading underscore. Each record gets the ``id`` of
    :func:`dc_ownership.record_id`, and its ``_dc2`` from ``ownership``
    (``{record id: _dc2}``) if it has an entry there.
    """
    ret = {
        "type": record.type,
        "name": convert_record_name_to_relative(domain, record.name),
        "ttl": int(record.ttl),
        "id": record_id(record.name, record.type, record.data),
    }
    if ownership and ret["id"] in ownership:
        ret["_dc2"] = ownership[ret["id"]]
    if record.type == 'SRV':
        fields = record.data.split()
        srvhostregex = re.match(r'(_[^.]+)\.(_[^.]+)(?:\.(.+))?$', ret["name"]) \
            if ret["name"] != '@' else None
        if len(fields) == 4 and all(f.isdigit() for f in fields[:3]) and srvhostregex:
            ret["priority"] = int(fields[0])
            ret["weight"] = int(fields[1])
            ret["port"] = int(fields[2])
            ret["data"] = _strip_dot(fields[3])
            ret["service"] = srvhostregex.group(1).lower()
            ret["protocol"] = srvhostregex.group(2)[1:].lower()
            ret["name"] = srvhostregex.group(3) or "@"
        else:
            ret["data"] = record.data
    elif record.type == 'MX':
        fields = record.data.split()
        if len(fields) == 2 and fields[0].isdigit():
            ret["priority"] = int(fields[0])
            ret["data"] = _strip_dot(fields[1])
        else:
            ret["data"] = record.data
    elif record.type == 'TXT':
        try:
            ret["data"] = parse_txt_data(record.data)
        except InvalidData:
            ret["data"] = record.data
    elif record.type in ['TYPE65301', 'TYPE65302']:
        ret["type"] = f"REDIR{record.type[6:]}"
        ret["data"] = record.data
    elif record.type in _DC_NAME_DATA_TYPES:
        ret["data"] = _strip_dot(record.data)
    else:
        ret["data"] = record.data
    return ret


def transform_records_to_dc_format(domain_name, records, ownership=None):
    return [transform_record_to_dc_format(domain_name, x, ownership) for x in records]


def encode_txt_data(text):
    """Encode TXT text as DNS presentation format for PowerDNS.

    The text is split into character-strings of at most 255 octets, each
    quoted; quotes, backslashes and octets outside printable ASCII are escaped.
    """
    octets = text.encode('utf-8')
    chunks = [octets[i:i + 255] for i in range(0, len(octets), 255)] or [b'']
    strings = []
    for chunk in chunks:
        out = []
        for b in chunk:
            if b in (0x22, 0x5c):
                out.append('\\' + chr(b))
            elif 0x20 <= b < 0x7f:
                out.append(chr(b))
            else:
                out.append(f'\\{b:03d}')
        strings.append('"' + ''.join(out) + '"')
    return ' '.join(strings)


def _is_apex(name):
    return name in (None, '', '@')


def transform_record_to_pdns_format(domain_name, record, fqdn=False):
    name = record.get("name")
    if record["type"] == 'SRV':
        name = f'{record["service"].lower()}._{record["protocol"].lstrip("_").lower()}' + \
               ('' if _is_apex(name) else f'.{name}')
    if fqdn:
        name = f"{domain_name}." if _is_apex(name) else \
            (name if name.endswith(".") else f'{name}.{domain_name}.')
    elif _is_apex(name):
        name = "@"
    ret = {
        "type": record["type"],
        "name": name,
        "ttl": record["ttl"] if "ttl" in record else 60
    }
    if record['type'] in ['REDIR301', 'REDIR302']:
        ret['type'] = f'TYPE65{record["type"][5:]}'
    if record["type"] == 'SRV':
        ret["data"] = f'{record["priority"]} {record["weight"]} {record["port"]} ' \
                      f'{to_idna(record["data"], "encode")}'
    elif record["type"] == 'MX':
        ret["data"] = f'{record["priority"]} {to_idna(record["data"], "encode")}'
    elif record["type"] == 'TXT':
        ret["data"] = encode_txt_data(record["data"])
    elif record["type"] in _DC_NAME_DATA_TYPES:
        ret["data"] = to_idna(record["data"], "encode")
    else:
        ret["data"] = record.get("data", "")
    return ret


def transform_records_to_pdns_format(domain_name, records, fqdn=False):
    ret = []
    for record in (transform_record_to_pdns_format(domain_name, x, fqdn) for x in records):
        if record in ret:
            current_app.logger.debug(f'Removing duplicate RR: {record}')
        else:
            ret.append(record)
    return ret


DcChanges = namedtuple('DcChanges', 'created deleted changed final')


def _record_content(record):
    return {k: v for k, v in record.items() if not k.startswith('_') and k != 'id'}


def apply_result_changes(result):
    """Turn a domainconnectzone.v2 ApplyResult into :class:`DcChanges`
    (records to add, to delete, ``(before, after)`` changes, final zone), as
    the library reports them. Changes of the ownership metadata only
    (``_dc2``) are left out, as they do not change the record."""
    changed = [(before, after) for before, after in result.changed
               if _record_content(before) != _record_content(after)]
    return DcChanges(list(result.created), list(result.deleted), changed, result.final)


def apply_result_to_lists(result):
    """Turn a domainconnectzone.v2 ApplyResult into the lists
    (records to add, records to delete, final zone): each change contributes
    its *after* record to the additions and its *before* record to the
    deletions."""
    changes = apply_result_changes(result)
    return (
        changes.created + [after for _, after in changes.changed],
        changes.deleted + [before for before, _ in changes.changed],
        changes.final,
    )


def apply_result_to_pdns_format(domain_name, result):
    """Convert an ApplyResult into :class:`DcChanges` of PowerDNS-format
    records; ``changed`` holds ``(before, after)`` pairs."""
    changes = apply_result_changes(result)

    def pdns(records):
        return transform_records_to_pdns_format(domain_name, records)

    return DcChanges(
        pdns(changes.created),
        pdns(changes.deleted),
        [(transform_record_to_pdns_format(domain_name, before),
          transform_record_to_pdns_format(domain_name, after))
         for before, after in changes.changed],
        pdns(changes.final),
    )


def strip_query_param(query_string, name):
    """Remove every ``name=...`` parameter from a raw query string, keeping the
    rest exactly as received (no reordering, decoding or re-encoding)."""
    return '&'.join(p for p in query_string.split('&')
                    if p and p != name and not p.startswith(name + '='))


def _submitted_record(domain_name, record):
    """A record in the format of Record.apply, from a PowerDNS-format record."""
    return {
        "record_name": record["name"],
        "record_type": record["type"],
        "record_status": "Active",
        "record_ttl": f'{record["ttl"]}',
        "record_data": record["data"]
    }


def _rrset_key_and_id(record, domain_name, dc_record):
    """The rrset (name, type) and the record id of a record of the zone-record
    model, as Record.apply writes it (``record``: a Record)."""
    pdns_record = transform_record_to_pdns_format(domain_name, dc_record)
    rrset = record.build_rrsets(domain_name, [_submitted_record(domain_name, pdns_record)])[0]
    return (rrset['name'], rrset['type']), \
        record_id(rrset['name'], rrset['type'], rrset['records'][0]['content'])


def dc_comments_for_zone(domain_name, final_records):
    """Return the Domain Connect comments of a zone, ``{(rrset name, type):
    content or None}``, from the final records of an apply (zone-record
    model, with ``_dc2``). Every rrset of the zone has an entry, None if none
    of its records has ownership entries."""
    record = Record()
    ownership = {}
    for dc_record in final_records:
        key, rr_id = _rrset_key_and_id(record, domain_name, dc_record)
        ownership.setdefault(key, {})[rr_id] = dc_record.get('_dc2')
    return {key: build_dc_comment(records) for key, records in ownership.items()}


def dc_records_to_save(domain_name, final_records, submitted):
    """The records for Record.apply of a zone edited by hand, after the
    library's edit (``final_records``, zone-record model).

    ``submitted`` maps the record ids of the records the editor submitted to
    them. A final record the editor submitted is saved as submitted (TTL,
    status and comment included). Any other final record was changed by the
    library (e.g. an SPF record recomputed without a removed template's
    rules): it is saved with its new data and the TTL, status and comment of
    the submitted record it was before (by its client id), if any.
    """
    record = Record()
    records = []
    for dc_record in final_records:
        _, rr_id = _rrset_key_and_id(record, domain_name, dc_record)
        if rr_id in submitted:
            records.append(submitted[rr_id])
            continue
        new = _submitted_record(domain_name, transform_record_to_pdns_format(domain_name, dc_record))
        before = submitted.get(dc_record.get('id'))
        if before:
            new.update({k: before[k] for k in ('record_ttl', 'record_status', 'record_comment')
                        if k in before})
        records.append(new)
    return records


def apply_dc_template_to_zone(domain_name, dc_output, provider_id,
    service_id, host, username, domain_id, dc_comments=None, remove=False):
    """Save the final zone of a template apply (``remove``: of a template
    removal) with Record.apply, and log it in the history."""
    if remove:
        action = (f'Remove Domain Connect template {provider_id}/{service_id} '
                  f'from domain {pretty_domain_name(domain_name)} and host {host}')
    else:
        action = (f'Apply Domain Connect template {provider_id}/{service_id} '
                  f'to domain {pretty_domain_name(domain_name)} and host {host}')
    try:
        r = Record()
        submitted_record = [_submitted_record(domain_name, x) for x in dc_output.final]
        current_app.logger.debug(f'RRs to save: {submitted_record}')

        result = r.apply(domain_name, submitted_record, dc_comments=dc_comments)
        if result['status'] == 'ok':
            history = History(
                msg=action,
                detail = json.dumps({
                        'domain': domain_name,
                        'add_rrsets': result['data'][0]['rrsets'],
                        'del_rrsets': result['data'][1]['rrsets']
                    }),
                created_by=username,
                domain_id=domain_id)
            history.add()
        else:
            history = History(
                msg=f'Failed: {action}',
                detail = json.dumps({
                        'domain': domain_name,
                        'msg': result['msg'],
                    }),
                created_by=username)
            history.add()
            raise DomainConnectApplyException(result)
    except Exception as e:
        current_app.logger.error(
            'Cannot apply Domain Connect record changes. Error: {0}'.format(e))
        current_app.logger.debug(traceback.format_exc())
        raise
 
_DC_VERSIONS = {}


def dc_versions():
    """Versions of the Domain Connect parts, read once per process:

    - ``domainconnectzone``: the installed Domain Connect library;
    - ``editor_release``: the release version of the Domain Connect edition
      (``lib/dc_version.py``, e.g. ``1.0.0+pda.2026.08.1``).

    A value is None if it cannot be determined.
    """
    if not _DC_VERSIONS:
        try:
            library = version('domainconnectzone')
        except PackageNotFoundError:
            library = None
        try:
            release = read_release_version(current_app.root_path)
        except (RuntimeError, ValueError) as e:
            current_app.logger.warning(f'Cannot read the Domain Connect release version: {e}')
            release = None
        _DC_VERSIONS.update(domainconnectzone=library, editor_release=release)
    return dict(_DC_VERSIONS)


def _canonical_json(obj):
    """Return a canonical JSON byte string: keys sorted recursively, no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _hmac_signature(canonical_bytes):
    """Compute HMAC-SHA256 over *canonical_bytes* using the app config key.

    Returns the signature as a base64-encoded ASCII string, or None when no
    key is configured (signing/verification is skipped).
    """
    key = current_app.config.get('DC_APPLY_STATE_HMAC_KEY')
    if not key:
        return None
    key_bytes = bytes.fromhex(key) if isinstance(key, str) else key
    sig = hmac.new(key_bytes, canonical_bytes, hashlib.sha256).digest()
    return b64encode(sig).decode('ascii')


def encode_apply_state(template, zone_records, domain, host, group_ids,
                       params, ignore_signature, multi_aware, dc_apply_result,
                       testdata=None):
    """Encode DomainConnect apply inputs and result into a compact URL-safe token.

    The payload is a JSON object signed with HMAC-SHA256 (when
    DC_APPLY_STATE_HMAC_KEY is set), gzip-compressed and encoded as URL-safe
    base64 without padding (``-`` and ``_``, RFC 4648 section 5), so it can be
    embedded as a single query-string parameter that survives a URL being
    percent-decoded once.

    ``metadata`` records the versions of the Domain Connect library and of the
    editor release that wrote the token (see :func:`dc_versions`). It is
    covered by the signature; a re-encoded token gets the current versions.

    Signature procedure:
      1. Build the payload dict (without ``_signature``).
      2. Serialise it as canonical JSON (keys sorted, no whitespace).
      3. Compute HMAC-SHA256 over the canonical bytes.
      4. Add ``_signature`` (base64 of the digest) to the payload.
      5. Re-serialise the full payload (compact, key order unspecified), compress,
         and encode as unpadded URL-safe base64.
    """
    # params may be a Werkzeug ImmutableMultiDict or similar mapping; convert
    # to a plain dict of lists so it round-trips cleanly through JSON.
    if hasattr(params, 'to_dict'):
        params_serialisable = params.to_dict(flat=False)
    else:
        params_serialisable = dict(params)

    payload = {
        "template": template,
        "zone_records": zone_records,
        "domain": domain,
        "host": host,
        "group_ids": group_ids,
        "params": params_serialisable,
        "ignore_signature": ignore_signature,
        "multi_aware": multi_aware,
        "dc_apply_result": dc_apply_result,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "testdata": testdata or {},
        # what produced the token; informational, not read back
        "metadata": dc_versions(),
    }

    sig = _hmac_signature(_canonical_json(payload))
    if sig is not None:
        payload["_signature"] = sig

    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    compressed = gzip.compress(raw)
    return urlsafe_b64encode(compressed).rstrip(b'=').decode('ascii')


def _decode_token_bytes(token):
    """Decode the base64 of a token, URL-safe or standard (older tokens).

    Older tokens used standard base64 (``+``, ``/``, ``=`` padding). When such a
    link is percent-decoded once before it is opened, ``+`` arrives as a space,
    so spaces are read back as ``+``. Standard base64 has no ``-`` or ``_``, so
    both alphabets can be decoded as URL-safe after mapping ``+`` and ``/``.
    """
    if not isinstance(token, str):
        raise ValueError("apply_state token must be a string")
    text = token.strip().replace(' ', '+').replace('+', '-').replace('/', '_')
    text = text.rstrip('=')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', text) or len(text) % 4 == 1:
        raise ValueError("apply_state token is not valid base64")
    return urlsafe_b64decode(text + '=' * (-len(text) % 4))


def normalize_apply_state_token(token):
    """Return *token* as unpadded URL-safe base64, the format new tokens use.

    The bytes, and so the signature inside them, are unchanged.
    """
    return urlsafe_b64encode(_decode_token_bytes(token)).rstrip(b'=').decode('ascii')


def decode_apply_state(token, verification_required=False):
    """Decode a token produced by :func:`encode_apply_state`.

    Returns the original payload dict (``_signature`` key removed).

    Signature verification is opportunistic: if ``_signature`` is present in
    the token it is always verified, regardless of *verification_required*.
    *verification_required* additionally mandates that the signature must exist.

    Parameters
    ----------
    token:
        The token string: URL-safe base64, or standard base64 as written by
        earlier versions.
    verification_required:
        When *True*, the ``_signature`` field must be present and valid.
        When *False*, a missing signature is accepted, but a present signature
        that fails verification still raises :class:`ValueError`.
    """
    compressed = _decode_token_bytes(token)
    raw = gzip.decompress(compressed)
    payload = json.loads(raw.decode('utf-8'))

    sig = payload.pop("_signature", None)

    if verification_required and sig is None:
        raise ValueError("apply_state token has no _signature")

    if sig is not None:
        expected = _hmac_signature(_canonical_json(payload))
        if expected is None:
            raise ValueError(
                "DC_APPLY_STATE_HMAC_KEY is not configured; cannot validate signature")
        if not hmac.compare_digest(sig, expected):
            raise ValueError("apply_state token signature mismatch")

    return payload


def add_query_params(url, params):
    url_parts = list(urlparse.urlparse(url))
    query = dict(urlparse.parse_qsl(url_parts[4]))
    query.update(params)

    url_parts[4] = urlencode(query)

    return urlparse.urlunparse(url_parts)