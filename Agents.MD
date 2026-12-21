# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A fork of PowerDNS-Admin (Flask web UI for PowerDNS) that adds [Domain Connect](https://www.domainconnect.org/) support: a DNS-provider-side template apply flow, plus a template editor/tester. Most fork-specific work happens in `powerdnsadmin/routes/domainconnect.py`, `powerdnsadmin/lib/dc_utils.py`, `powerdnsadmin/templates/dc_*.html` and `base_open.html`. The template engine itself is an external library, `domainconnectzone`, pinned by git tag or commit in `requirements.txt` (Domain-Connect/DomainConnectApplyZone); many commits are just bumps of that tag.

Upstream is merged into the fork (last: release 2026.08.1), so keep edits to upstream files small. Other fork changes in upstream files: the `dc_*` settings, the `js_jsoneditor` bundle, sponsor includes, the sidebar entry, returning to the requested URL after login (`session['next']`), and the Templates clone in `docker/common/Dockerfile.app`.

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

## Architecture

**PowerDNS is the source of truth for records.** The local database holds users, roles, accounts, API keys, settings, history and a synced list of zones (`Domain`), but no records. `Record` and `RecordEntry` are not tables. `Domain.update()` syncs the zone list from PowerDNS (also run by `update_zones.py` as a cron job). `Record.apply(domain, submitted_records)` takes the *complete desired zone*, diffs it against the live rrsets, and PATCHes deletes and then replaces, so any editable-type record missing from the input is deleted.

**Request layers.** Blueprints are registered in `powerdnsadmin/routes/__init__.py`. Authorization is by decorators in `decorators.py`: session/role ones for the UI, and `api_*` (basic auth) and `apikey_*` ones for the API. Under `/api/v1`, `/pdnsadmin/*` manages local objects while `/servers/*` is proxied to PowerDNS through `lib/helper.py:forward_request`. CSRF is enforced globally by SeaSurf; new non-browser endpoints must be exempted in `create_app`.

**Configuration.** `create_app` loads `default_config.py`, then the file named by `FLASK_CONF`, then the `create_app` argument, then environment variables (`AppSettings.load_environment`). `AppSettings` in `lib/settings.py` holds the defaults and types of every runtime setting. The `Setting` model stores the values edited in the admin UI; a Flask config or environment value with the upper-cased name overrides the database. To add a setting, put it in both `defaults` and `types`, and in the list in `routes/admin.py` for it to appear in the UI.

**Assets.** Bundles are defined in `assets.py`. The template editor imports the `js_jsoneditor` bundle (vanilla-jsoneditor) as an ES module, so it must stay separate from `js_main`.

**Templates.** Pages use AdminLTE 4, Bootstrap 5 and Font Awesome 7, and set `page_title` and `breadcrumb_items` instead of rendering their own header. Shared JavaScript helpers (`showModal`, `hideModal`, `showErrorModal`, `initDataTable`, `applyChanges`) are in `static/custom/js`.

### Domain Connect flow

All routes are under `/dc`. Templates are JSON files in the folder named by the `dc_template_folder` setting (default `/app/DomainConnectTemplates`), not in the database. The editor also needs `template.schema` from that folder (part of the Domain-Connect/Templates repo).

- **Apply** (`/dc/sync/v2/.../apply`, then `/apply-finalize`): load rrsets, `load_records`, `transform_records_to_dc_format`, `domainconnectzone.v2.DomainConnect.apply_template`, `apply_result_to_pdns_format`. The library's v2 (draft-05) API returns an `ApplyResult` (`created`, `deleted`, `changed`, `final`); `apply_result_to_lists` turns it into `(records to add, records to delete, final zone)`, leaving out changes of the ownership metadata only. Step 1 shows a preview; finalize recomputes everything and passes the final zone to `Record.apply`. The library verifies the signature over the raw query string as received (with `sig` and `key`); only `_csrf` is removed (`extract_domain_connect_params`), so do not rebuild or reorder it.
- **Format conversion** in `dc_utils.py` maps PowerDNS records to the v2 zone-record model and back: relative names (`@`), MX/SRV fields as ints, SRV `service` with and `protocol` without the leading `_`, names in data without the trailing dot, TXT as decoded text (`parse_txt_data` in, `encode_txt_data` out, split into 255-octet strings), and `REDIR301`/`REDIR302`, which are stored in PowerDNS as `TYPE65301`/`TYPE65302`. Each zone record gets an `id`: PowerDNS has no record ids, so `dc_ownership.record_id` hashes owner name, type and content (canonicalised with dnspython, as PowerDNS rewrites e.g. AAAA content) into 12 characters. Comments and the disabled flag are not carried through: finalize submits every record as Active with no comment.
- **Template tracking** (setting `dc_track_templates`, off by default; `multi_aware` follows it): the `_dc2` ownership of the records of an RRset is stored in one PowerDNS comment of that RRset, account `domainconnect`, content `{"v":1,"records":{"<record id>":[...]}}` (`lib/dc_ownership.py`). PowerDNS comments belong to the RRset and come back unordered, so they are keyed by record id. `Record.get_rrsets` moves that comment to `_dc_comment`, so it is never shown or edited as a record comment; `Record.apply` puts it back into every REPLACE, pruned to the records that remain, or writes the comments given in `dc_comments` (finalize, built by `dc_comments_for_zone`). Needs a backend that stores comments (gmysql, gpgsql, gsqlite3); a comment holds at most 65535 bytes in gmysql.
- **Template editor**: `/dc/admin/templates/*` requires login and Operator role or the `allow_user_manage_dc_templates` setting; saving also requires access to the zone named by `providerId`. `/dc/free/templateedit` is the same editor, public and without saving. Both share `template_edit_post_intern` and `dc_template_edit.html`.
- **Shareable test links**: `encode_apply_state`/`decode_apply_state` pack a test run into a gzip+base64 `token` parameter, signed with HMAC when the `DC_APPLY_STATE_HMAC_KEY` environment variable (hex) is set (Flask config only, not the admin UI). Opening a link accepts unsigned tokens; `/dc/free/update_testdata_token` requires a valid signature and therefore fails if no key is set.
