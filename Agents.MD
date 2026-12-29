# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A fork of PowerDNS-Admin (Flask web UI for PowerDNS) that adds [Domain Connect](https://www.domainconnect.org/) support: a DNS-provider-side template apply flow, plus a template editor/tester. Most fork-specific work happens in `powerdnsadmin/routes/domainconnect.py`, `powerdnsadmin/lib/dc_utils.py`, `powerdnsadmin/templates/dc_*.html` and `base_open.html`. The template engine itself is an external library, `domainconnectzone`, pinned by git tag or commit in `requirements.txt` (Domain-Connect/DomainConnectApplyZone); many commits are just bumps of that tag.

Upstream is merged into the fork (last: release 2026.08.1), so keep edits to upstream files small. Other fork changes in upstream files: the `dc_*` settings, the Domain Connect edition version in the `base.html` footer, the repository condition of `release-notes.yml`, the `js_jsoneditor` bundle, sponsor includes, the sidebar entry, returning to the requested URL after login (`session['next']`), and the Templates clone in `docker/common/Dockerfile.app`.

`.plan/` holds working notes of a branch (implementation state, open points), checked in while the work is in progress. Keep them current; remove the folder before merging. The `Plan folder` workflow fails a pull request that is ready for review while the folder has files (draft pull requests are skipped).

## Versioning

Releases of this edition are versioned `<extension version>+pda.<upstream version>`, e.g. `1.0.0+pda.2026.08.1` (valid Semantic Versioning; `powerdnsadmin/lib/dc_version.py`). `powerdnsadmin/DC_VERSION` holds the extension version, `MAJOR.MINOR.PATCH` with semver meaning for the edition (MAJOR: breaking for operators, MINOR: features, PATCH: fixes). `powerdnsadmin/VERSION` stays upstream's version (CalVer); it is build metadata and takes no part in the order of releases. So every new upstream base needs a new extension version: at least a PATCH bump for an upstream update with fixes only, MINOR if upstream adds features, MAJOR if it breaks compatibility. Git tags are `v` plus the release version (`v1.0.0+pda.2026.08.1`).

The `Release version` workflow (`.github/scripts/validate-dc-release.py`) checks pull requests (the extension version must not go down, and must go up when `VERSION` changes) and release tags (the tag matches the files, and its extension version is greater than that of every earlier `v*+pda.*` tag). Upstream's CalVer release workflows (`build-and-publish.yml`, `release-notes.yml`) run only in the upstream repository. The fork's production image comes from `dc-docker-image.yml`: `docker/common/Dockerfile.app` (production, amd64 and arm64) pushed to `ghcr.io/<owner>/<repo>` (lower case) with `GITHUB_TOKEN`; a release tag `v1.0.0+pda.2026.08.1` is checked like in `Release version` and tagged `1.0.0-pda.2026.08.1` (Docker tags cannot hold `+`), `1.0.0`, `1.0` and `latest`; pushes to master give `edge`, every build `sha-<commit>`; a manual run builds the selected branch, or with input `tag` an existing release (the workflow comes from the branch, so this works for tags older than the workflow). The release version is shown in the footers (`DC_RELEASE_VERSION`, a context processor in `routes/domainconnect.py`); `APP_VERSION` stays upstream's version. `dc_versions()` in `lib/dc_utils.py` reads the library and release versions; the online editor's test-link tokens (`encode_apply_state`) carry both as signed `metadata` (`domainconnectzone`, `editor_release`), informational only. Tokens are gzip plus unpadded URL-safe base64, so a link survives being percent-decoded once; `decode_apply_state` also reads the standard base64 of older links (a space read as `+`), the free editor re-issues an old token in the new format (same bytes and signature) and shows an error for one it cannot read instead of the default template.

## Commands

Python 3.12+ and system libraries for MySQL client, PostgreSQL, xmlsec1 and LDAP (full list in `.github/workflows/tests.yml`). There is no default database: `SQLALCHEMY_DATABASE_URI` (or `DATABASE_*`) must be set.

```bash
pip install -r requirements-dev.txt                # includes requirements.txt
corepack enable && YARN_NODE_LINKER=node-modules yarn install --immutable
ln -s ../../node_modules powerdnsadmin/static/node_modules
export FLASK_APP=powerdnsadmin/__init__.py SQLALCHEMY_DATABASE_URI=mysql://user:pw@127.0.0.1/db
flask db upgrade
flask assets build                                 # into powerdnsadmin/static/generated
python run.py                                      # debug server on 127.0.0.1:9191
flask db migrate -m "message"                      # new Alembic migration after model changes
```

`docker-compose.yml` in the root is the fork's full stack (app on port 8090, MariaDB, PowerDNS). It reads credentials from `.env` and mounts a checkout of the Domain-Connect/Templates repo from `../Templates` (`prepare_system_ubuntu.sh` creates that checkout and the expected uids/gids). The compose files under `docker/` are upstream's dev, test and browser-test environments, see `docs/running_tests.md`.

The dev container (`.devcontainer/`) has its own Docker daemon (docker-in-docker) for running these stacks.

Tests use pytest and all suites need the MySQL database from `configs/test.py`; smoke and integration also need a live PowerDNS, found through `PDNS_PROTO`, `PDNS_HOST`, `PDNS_PORT` and `PDNS_API_KEY`. The test fixtures drop the whole schema, so never point them at a real database. CI runs the three suites on pull requests.

```bash
pytest tests/unit
pytest tests/smoke tests/integration
pytest tests/integration/test_domainconnect.py -k <name>
docker compose -f docker/docker-compose-test.yml up --build --abort-on-container-exit --exit-code-from python-tests
python -W error::SyntaxWarning -m compileall -q powerdnsadmin tests    # checked by CI
```

In the dev container, run single suites through the test stack: `docker compose -f docker/docker-compose-test.yml run --rm python-tests tests/unit` (paths after the service name replace the default of all suites). Rebuild the image (`... build -q python-tests`) after code changes, because the code is copied into it. Suites in the same compose project share one database, so run them one after another; two projects in parallel (`-p`) did not work. When Docker runs out of space, `docker builder prune -f` frees the build cache of these rebuilds. `compose run --rm` leaves the test stack's MySQL and PowerDNS running; the dev container has little memory (about 1.6 GB), so stop them (`docker compose -f docker/docker-compose-test.yml down -v`) before the browser checks, which start a second MySQL: otherwise the host swaps, page loads time out and container DNS lookups fail. For the same reason `dc-ux/run.sh` starts MySQL with small buffers and keeps the Playwright install in `$TMPDIR/dc-ux/node`.

### Browser checks (Playwright)

The sandbox cannot connect to containers, so the browser runs in a container on the compose network: the official image `mcr.microsoft.com/playwright:v1.61.0-noble`, with the `playwright@1.61.0` npm package installed at run time (it must match the browser builds in the image; `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`). `docker/browser-test/dc-ux/run.sh [output-dir]` does all of it for the Domain Connect flows and takes screenshots:

- app: the `python-tests` image, started with the browser-test startup scripts (`docker/browser-test`, mounted, run through `sh` as they are not executable in a checkout) in the `docker-compose-browser-test.yml` stack; it seeds the login `browser-admin` / `BrowserTest123!`;
- Domain Connect templates from `dc-ux/templates`, plus `template.schema` from Domain-Connect/Templates (the editor needs it), mounted at `/app/DomainConnectTemplates`; settings such as `DC_TRACK_TEMPLATES` set as environment variables;
- `seed_zone.py` creates `ux-example.org` through the PowerDNS API and syncs it with `Domain().update()`; run it with `/usr/bin/python3.13` and the venv on `PYTHONPATH` (`/opt/venv/bin/python` can fail to exec);
- `ux.js` drives the free editor and two apply flows. Set the editor content with `window.editor.set({text})`; select-all and typing into the CodeMirror editor do not replace the text reliably.

## Architecture

**PowerDNS is the source of truth for records.** The local database holds users, roles, accounts, API keys, settings, history and a synced list of zones (`Domain`), but no records. `Record` and `RecordEntry` are not tables. `Domain.update()` syncs the zone list from PowerDNS (also run by `update_zones.py` as a cron job). `Record.apply(domain, submitted_records)` takes the *complete desired zone*, diffs it against the live rrsets, and PATCHes deletes and then replaces, so any editable-type record missing from the input is deleted.

**Request layers.** Blueprints are registered in `powerdnsadmin/routes/__init__.py`. Authorization is by decorators in `decorators.py`: session/role ones for the UI, and `api_*` (basic auth) and `apikey_*` ones for the API. Under `/api/v1`, `/pdnsadmin/*` manages local objects while `/servers/*` is proxied to PowerDNS through `lib/helper.py:forward_request`. CSRF is enforced globally by SeaSurf; new non-browser endpoints must be exempted in `create_app`.

**Configuration.** `create_app` loads `default_config.py`, then the file named by `FLASK_CONF`, then the `create_app` argument, then environment variables (`AppSettings.load_environment`). `AppSettings` in `lib/settings.py` holds the defaults and types of every runtime setting. The `Setting` model stores the values edited in the admin UI; a Flask config or environment value with the upper-cased name overrides the database. To add a setting, put it in both `defaults` and `types`, and in the list in `routes/admin.py` for it to appear in the UI.

**Assets.** Bundles are defined in `assets.py`. The template editor imports the `js_jsoneditor` bundle (vanilla-jsoneditor) as an ES module, so it must stay separate from `js_main`.

**Templates.** Pages use AdminLTE 4, Bootstrap 5 and Font Awesome 7, and set `page_title` and `breadcrumb_items` instead of rendering their own header. Shared JavaScript helpers (`showModal`, `hideModal`, `showErrorModal`, `initDataTable`, `applyChanges`) are in `static/custom/js`.

### Domain Connect flow

**Keep upstream files nearly untouched.** This fork is synced with upstream PowerDNS-Admin, so Domain Connect code lives in its own modules (`routes/domainconnect.py`, `lib/dc_*.py`, `templates/dc_*.html`) and upstream files only get one-line hooks: an import plus a call (`routes/domain.py`: `**dc_zone_page_context(...)`, `dc_record_edit(...)` in `record_apply`; `static/custom/js/custom.js`: only the Cancel fix, the editor's save is wrapped from `dc_zone_macros.html`; `models/record.py`: `split_dc_comment`, `take_dc_comments`, `add_dc_comments_to_payload`) or a macro call (`domain.html`: `dc_zone_*` from `dc_zone_macros.html`). Put new logic and markup behind such hooks rather than into upstream code, to keep merge conflicts unlikely.


All routes are under `/dc`. Templates are JSON files in the folder named by the `dc_template_folder` setting (default `/app/DomainConnectTemplates`), not in the database. The editor also needs `template.schema` from that folder (part of the Domain-Connect/Templates repo).

- **Apply** (`/dc/sync/v2/.../apply`, then `/apply-finalize`): load rrsets, `load_records`, `transform_records_to_dc_format`, `domainconnectzone.v2.DomainConnect.apply_template`, `apply_result_to_pdns_format`. The library's v2 (draft-05) API returns an `ApplyResult` (`created`, `deleted`, `changed`, `final`); `apply_result_to_lists` turns it into `(records to add, records to delete, final zone)`, leaving out changes of the ownership metadata only. Step 1 is the consent screen: template operations, record changes (add / change as before/after pairs from `ApplyResult.changed` / delete; no pairing of our own; collapsed when only adding or, with tracking, only touching template-owned records), current zone and zone after apply (hidden by default), Apply at the bottom. Step 2 shows the template operations and the same zone-after-apply table. The data comes from `lib/dc_apply_view.apply_view`, the tables from `templates/dc_apply_macros.html`; finalize recomputes everything, with the template instance id the consent screen chose (`_dc_instance` in the Apply link, passed as `unique_id`), and passes the final zone to `Record.apply`. The library verifies the signature over the raw query string as received (with `sig` and `key`); only `_csrf` and `_dc_instance` are removed (`extract_domain_connect_params`), so do not rebuild or reorder it.
- **Template removal and hand edits** (library `remove_template` / `edit_records`, `EditResult` with `removed_instances`): the zone page's templates card links to `/dc/zone/<zone>/templates/remove` (the consent screen with `dc_remove`), then `remove-finalize`. The record editor's save first posts to `/dc/zone/<zone>/edit-check`; if templates would be removed, a dialog offers removing them too (`_dc_cascade: true` in the save request) or saving only the changes. `dc_record_edit` (hook in `record_apply`) diffs the submitted records against the zone by record id and runs `edit_records` with `conflicts='none'`; any library error falls back to saving as submitted.
- **Format conversion** in `dc_utils.py` maps PowerDNS records to the v2 zone-record model and back: relative names (`@`), MX/SRV fields as ints, SRV `service` with and `protocol` without the leading `_`, names in data without the trailing dot, TXT as decoded text (`parse_txt_data` in, `encode_txt_data` out, split into 255-octet strings), and `REDIR301`/`REDIR302`, which are stored in PowerDNS as `TYPE65301`/`TYPE65302`. Each zone record gets an `id`: PowerDNS has no record ids, so `dc_ownership.record_id` hashes owner name, type and content (canonicalised with dnspython, as PowerDNS rewrites e.g. AAAA content) into 12 characters. Comments and the disabled flag are not carried through: finalize submits every record as Active with no comment.
- **Template tracking** (setting `dc_track_templates`, on by default; `multi_aware` follows it): the `_dc2` ownership of the records of an RRset is stored in one PowerDNS comment of that RRset, account `domainconnect`, content `{"v":1,"records":{"<record id>":[...]}}` (`lib/dc_ownership.py`). PowerDNS comments belong to the RRset and come back unordered, so they are keyed by record id. `Record.get_rrsets` moves that comment to `_dc_comment`, so it is never shown or edited as a record comment; `Record.apply` puts it back into every REPLACE, pruned to the records that remain, or writes the comments given in `dc_comments` (finalize, built by `dc_comments_for_zone`). Needs a backend that stores comments (gmysql, gpgsql, gsqlite3); a comment holds at most 65535 bytes in gmysql.
- **Template editor**: `/dc/admin/templates/*` requires login and Operator role or the `allow_user_manage_dc_templates` setting; saving also requires access to the zone named by `providerId`. `/dc/free/templateedit` is the same editor, public and without saving. Both share `template_edit_post_intern` and `dc_template_edit.html`.
- **Shareable test links**: `encode_apply_state`/`decode_apply_state` pack a test run into a gzip+base64 `token` parameter, signed with HMAC when the `DC_APPLY_STATE_HMAC_KEY` environment variable (hex) is set (Flask config only, not the admin UI). Opening a link accepts unsigned tokens; `/dc/free/update_testdata_token` requires a valid signature and therefore fails if no key is set.
