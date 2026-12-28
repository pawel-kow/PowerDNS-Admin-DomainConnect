# Domain Connect: domainconnectzone v2 (draft-05)

Working notes for branch `claude/domainconnectzone-v2` (PR #25). This folder must be removed
before the PR is merged; the `Plan folder` workflow fails while it has files.

## Implemented

### Library
- `domainconnectzone==5.0.0` from PyPI (release tag `v5.0.0` of
  `Domain-Connect/DomainConnectApplyZone`): draft-05 v2 API, with template removal and
  record editing (`remove_template`, `edit_records`, `EditResult`; PR #144).
- It requires `dnspython>=2.9.2`: the upstream pin in `requirements.txt` is raised from
  2.8.0 to 2.9.2 (one line; take upstream's pin again once it is at least 2.9.2).
- All code uses `domainconnectzone.v2` (`DomainConnect`, `DomainConnectTemplates`);
  exceptions still come from `domainconnectzone`.

### Apply flow (`routes/domainconnect.py`)
- The received query string (with `sig` and `key`) goes to the library as `query_string`;
  only `_csrf`, added by the finalize link, is removed (`strip_query_param`).
- `mode` is the default `"sync"`; templates with `syncBlock: true` are refused.
- A template that cannot be loaded gives 404.
- What both apply screens show is built by `lib/dc_apply_view.apply_view`
  (`DcApplyView`), the tables are macros in `templates/dc_apply_macros.html`. Same in both
  tracking modes.
- Consent screen (`dc_apply_step1.html`), top to bottom: template operations
  (templates by provider and service names, ids on hover; added / updated / removed; the applied one is always listed, as added without tracking),
  record changes (summary line, then add / change (before / after, from
  `ApplyResult.changed`) / delete tables in a collapsible block), buttons to show the
  current zone and the zone after the apply (both hidden by default), Apply button.
- The record change tables are collapsed when the apply only adds records, or, with
  tracking, when every removed or changed record is owned by templates only (a
  `preExisting` owner counts as not a template). One click shows them.
- The zone after the apply marks records added / changed (before struck through) /
  removed. The result screen (`dc_apply_step2.html`) shows the template operations, then
  the same table. Both zone tables have an Owner column when any record has an owner.
- Owner badges name the template by its `providerName: serviceName`, looked up in the
  template folder (ids if the template is not there); the ids and the instance id are the
  badge's title, shown on hover.
- The consent screen chooses the template instance id (a uuid) and passes it to finalize
  in the `_dc_instance` parameter of the Apply link; both screens call `apply_template`
  with it as `unique_id`, so finalize applies what was shown. Finalize takes it only if
  it is a uuid not used in the zone yet. `_dc_instance` and `_csrf` are removed from the
  query string before the signature check. On a re-apply (group or full, not
  multiInstance) the library keeps the previous instance id instead (5.0.0, #141).
  An apply link without `host` is applied with host `''` (the domain itself): with
  `None` the library stores `host: null` and finds no previous instance on a re-apply,
  so the id changed. Entries written before with `host: null` are not matched by a
  re-apply with `''` (the template's records are still replaced by its conflict rules,
  and the removal treats both as the domain).
- Changes reported by the library are shown as they are; there is no own pairing logic.
  Changes of the ownership metadata only are not shown.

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

### Zone page (`routes/domain.py`, `domain.html`)
- Upstream files have one-line hooks only: `**dc_zone_page_context(...)`
  (`routes/domainconnect.py`) in the route, `dc_zone_*` macro calls
  (`templates/dc_zone_macros.html`) in the page.
- With template tracking on and any record owned by a template, a "Domain Connect
  templates" card above the record list lists the applied templates
  (`dc_apply_view.zone_templates`): provider and service names (ids on hover), host,
  group ids, number of records owned.
- Each owned record shows its owner badges in its Comment cell (ids and instance id on
  hover). They are kept in a hidden column 8 (after the hidden sorting column; the
  record editor reads cells 0-7 by index) and copied into the Comment cell on every
  table draw, so the editor never submits them as a comment. The header gets a cell
  for the hidden sorting column, which upstream leaves out.
- Hover texts are Bootstrap tooltips (in the page, so screenshots show them).
- An IPv6 PTR record shown as an address (`pretty_ipv6_ptr`) gets no badge.
- Each template in the card has a Remove button (editable zones). It opens a
  confirmation screen (`/dc/zone/<zone>/templates/remove?providerId&serviceId&host`), the
  apply consent screen with "Remove template" and Cancel: template operations (the
  template removed, others updated), record changes, current zone and zone after removal.
  `remove-finalize` (CSRF token in the link) recomputes it with
  `domainconnectzone.v2.remove_template` (all instances of the template on that host),
  saves the final zone with its ownership comments and writes a history entry. The
  template file is not needed.
- Record editor: Save and Cancel are both in the Actions cell (fix of the upstream bug
  in `custom.js editRow`, one line).
- Hand edits: `dc_zone_macros` wraps `applyRecordChanges` (custom.js). Before saving
  it posts the editor's records to `/dc/zone/<zone>/edit-check`, which diffs them
  against the zone by record id into removed and added records and runs
  `edit_records(cascade=True, conflicts='none')`. If the library removes template
  instances, a dialog lists them and the further record changes (deletes, changes,
  adds, as the library reports them), with three choices: remove the templates too
  (`_dc_cascade: true`), keep the templates and save only the changes
  (`_dc_cascade: false`), or cancel. `record_apply` has one hook line
  (`dc_record_edit`): with tracking and ownership in the zone it runs `edit_records`
  again with the chosen cascade, saves the ownership of the library's final zone and,
  with the cascade, the library's final records (each one as the editor submitted it,
  records the library changed with the TTL, status and comment they had). Without
  tracking, without ownership, or if the library rejects the edit (e.g. a record it
  cannot parse), the records are saved as submitted and ownership is pruned as before.
  Conflict rules are off (`conflicts='none'`): the editor saves what the user entered.

### Template editor
- Default template: SRV protocol `_tcp`, MX target a host name.
- After a template error the entered domain, host, variables and groups are kept
  (`_submitted_variables`).

## Tests
- Unit: `test_dc_utils.py`, `test_dc_apply_view.py` (also `zone_templates`),
  `test_dc_record_edit.py` (editor hook, records to save),
  `test_dc_instance_id.py`, `test_dc_ownership.py`, `test_record.py`, `test_settings.py`.
- Integration (`test_domainconnect.py`): apply, tracking on and off, re-apply (keeps the
  instance id), changed
  records in the preview, consent screen layout and identical zone table on both screens, template list on
  the zone page (shown with tracking, not without), template removal (confirmation,
  CSRF, finalize, history, not-applied template), editor edits (unowned record: no
  dialog, ownership kept; owned record removed keeping or removing the template),
  editor keeps values after an error. Every test sets
  `DC_TRACK_TEMPLATES` explicitly.
- Browser: `docker/browser-test/dc-ux/run.sh` (see "Browser checks" in `Agents.MD`) takes
  screenshots of the free editor cycle and of two SPFM applies on a zone with an SPF and a
  non-SPF TXT record at `@`; the first apply replaces the zone's MX, shown as a change.
  Each preview is taken collapsed and fully expanded (`-preview-expanded`), with hover
  shots of a template and an owner badge (`-hover-*`); on the zone page also the badges
  in the Comment cell, their hover and editing an owned record (the comment field stays
  empty, Cancel shown and used), removing a template (`remove-*`, `zone-3-after-remove`)
  and deleting a template's MX by hand with the dialog (`edit-1-*`) and the cascade
  (`edit-2-after-cascade`).
- Last full run (domainconnectzone 5.0.0, dnspython 2.9.2): unit + smoke + integration
  500 passed.

## Open points
- Upstream (DomainConnectApplyZone), to raise there rather than work around here:
  - `apply_template` treats host `None` differently from `''` when it looks for the
    previous instance (`remove_template` treats both as the domain itself); the app
    passes `''`;
  - an SPF record rebuilt by a removal is reported as delete + create, not as a change
    (the edit dialog lists both);
  - SPF change pairing: when an SPFM template adds another TXT record at the same name,
    the merged SPF record is reported as delete + create instead of a change (pairing rule
    3 sees two created TXT records). Seen in the first apply of the browser flow.
- Consent screen: the current-zone table shows names in data with the trailing dot and
  full owner names, the change and after-apply tables relative names without the trailing
  dot (display only).
- Tracking needs a PowerDNS backend that stores comments (gmysql, gpgsql, gsqlite3); with
  another backend the setting must be switched off. A comment holds at most 65535 bytes in
  gmysql.
- Upstream: the Cancel fix in `custom.js editRow` could be offered upstream.
- The removal confirmation is a GET link with a CSRF token, as the apply finalize link.
- An edit made in another session between the edit check and the save is caught by the
  zone serial check of `record_apply`.
- Other PowerDNS API clients that write `comments: []` remove the ownership data; it is then
  treated as records without owner.
