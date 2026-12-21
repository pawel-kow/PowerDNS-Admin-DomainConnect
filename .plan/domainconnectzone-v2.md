# Domain Connect: domainconnectzone v2 (draft-05)

Working notes for branch `claude/domainconnectzone-v2` (PR #25). This folder must be removed
before the PR is merged; the `Plan folder` workflow fails while it has files.

## Implemented

### Library
- `domainconnectzone` pinned to commit `7653ca4` of
  `Domain-Connect/DomainConnectApplyZone` branch
  `spec/sync-to-draft-ietf-dconn-domainconnect-05-editorial` (version 5.0.0, no tag yet).
- All code uses `domainconnectzone.v2` (`DomainConnect`, `DomainConnectTemplates`);
  exceptions still come from `domainconnectzone`.

### Apply flow (`routes/domainconnect.py`)
- The received query string (with `sig` and `key`) goes to the library as `query_string`;
  only `_csrf`, added by the finalize link, is removed (`strip_query_param`).
- `mode` is the default `"sync"`; templates with `syncBlock: true` are refused.
- A template that cannot be loaded gives 404.
- The preview shows records to add, records to change (before / after, from
  `ApplyResult.changed`), records to delete and the final zone. Changes reported by the
  library are shown as they are; there is no own pairing logic. Changes of the ownership
  metadata only are not shown.

### Record conversion (`lib/dc_utils.py`)
- PowerDNS records to the v2 zone-record model and back: relative names, MX/SRV numbers
  as ints, SRV `service` with / `protocol` without `_`, names in data without the trailing
  dot, TXT as decoded text (`parse_txt_data` in, `encode_txt_data` out with 255-octet
  strings), `TYPE65301`/`TYPE65302` as `REDIR301`/`REDIR302`.
- Each zone record has an `id`: `dc_ownership.record_id`, a 12-character hash of owner
  name, type and content canonicalised with dnspython (PowerDNS has no record ids and
  rewrites some content, e.g. AAAA).
- `apply_result_changes` / `apply_result_to_pdns_format` return `DcChanges`
  (`created`, `deleted`, `changed`, `final`).

### Template tracking (`lib/dc_ownership.py`, `models/record.py`)
- Setting `dc_track_templates`, on by default (pinned only in
  `tests/unit/test_settings.py`); `multi_aware` follows it.
- The `_dc2` entries of the records of an RRset are stored in one PowerDNS comment of that
  RRset, account `domainconnect`, content `{"v":1,"records":{"<record id>":[...]}}`.
- `Record.get_rrsets` moves that comment to `_dc_comment`, so the zone page never shows or
  edits it. `Record.apply` puts it back into every REPLACE, pruned to the records that
  remain (a record changed by hand loses its ownership), or writes the comments built by
  `dc_comments_for_zone` on finalize; an RRset whose ownership changed without record
  changes gets a comments-only REPLACE.

### Template editor
- Default template: SRV protocol `_tcp`, MX target a host name.
- After a template error the entered domain, host, variables and groups are kept
  (`_submitted_variables`).

## Tests
- Unit: `test_dc_utils.py`, `test_dc_ownership.py`, `test_record.py`, `test_settings.py`.
- Integration (`test_domainconnect.py`): apply, tracking on and off, re-apply, changed
  records in the preview, editor keeps values after an error. Every test sets
  `DC_TRACK_TEMPLATES` explicitly.
- Browser: `docker/browser-test/dc-ux/run.sh` (see "Browser checks" in `Agents.MD`) takes
  screenshots of the free editor cycle and of two SPFM applies on a zone with an SPF and a
  non-SPF TXT record at `@`; the first apply replaces the zone's MX, shown as a change.
- Last full run: unit + Domain Connect integration 339 passed; other integration + smoke
  133 passed (before the editor / preview changes, which touch only Domain Connect code).

## Open points
- Replace the commit pin by a release tag once the library publishes one.
- Upstream (DomainConnectApplyZone), to raise there rather than work around here:
  - keep the instance id on a multi-aware re-apply without `groupId` (issue text drafted,
    not yet filed: no access from this session);
  - SPF change pairing: when an SPFM template adds another TXT record at the same name,
    the merged SPF record is reported as delete + create instead of a change (pairing rule
    3 sees two created TXT records). Seen in the first apply of the browser flow.
- Preview: the current-zone table shows names in data with the trailing dot, the
  add / change / delete / final tables without it (display only).
- Tracking needs a PowerDNS backend that stores comments (gmysql, gpgsql, gsqlite3); with
  another backend the setting must be switched off. A comment holds at most 65535 bytes in
  gmysql.
- Other PowerDNS API clients that write `comments: []` remove the ownership data; it is then
  treated as records without owner.
