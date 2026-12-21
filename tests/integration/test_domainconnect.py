import json
import re
from html import unescape

import pytest
import requests

from powerdnsadmin.models.history import History
from powerdnsadmin.models.setting import Setting

ZONE = 'dc-example.org'
PROVIDER = 'exampleprovider.test'
SERVICE = 'website'
TEMPLATE = {
    'providerId': PROVIDER,
    'providerName': 'Example Provider',
    'serviceId': SERVICE,
    'serviceName': 'Website',
    'version': 1,
    'description': 'Test template',
    'records': [
        {'type': 'A', 'host': '@', 'pointsTo': '%ip%', 'ttl': 600},
        {'type': 'MX', 'host': '@', 'pointsTo': 'mail.example.net',
         'priority': 10, 'ttl': 600},
        {'type': 'SRV', 'service': '_sip', 'protocol': '_tcp', 'port': 443,
         'weight': 20, 'priority': 10, 'name': 'voip',
         'target': 'sip.example.net', 'ttl': 600},
        {'type': 'TXT', 'host': '@', 'data': 'hello', 'ttl': 600},
    ],
}
APPLY_URL = (f'/dc/sync/v2/domainTemplates/providers/{PROVIDER}'
             f'/services/{SERVICE}/apply')
FREE_EDITOR_URL = '/dc/free/templateedit'


def csrf_token(response):
    match = re.search(rb'name="_csrf_token" value="([^"]+)"', response.data)
    assert match is not None, 'page is missing a CSRF token'
    return match.group(1).decode()


def login(app, client):
    return client.post('/login', data={
        'username': app.config['TEST_ADMIN_USER'],
        'password': app.config['TEST_ADMIN_PASSWORD'],
        'auth_method': 'LOCAL',
        '_csrf_token': csrf_token(client.get('/login')),
    })


@pytest.fixture
def template_folder(app, initial_data, tmp_path, monkeypatch):
    (tmp_path / f'{PROVIDER}.{SERVICE}.json').write_text(json.dumps(TEMPLATE))
    monkeypatch.setitem(app.config, 'DC_TEMPLATE_FOLDER', str(tmp_path))
    return tmp_path


@pytest.fixture
def zone(app, client, initial_data, basic_auth_admin_headers):
    """Create a zone and return a function that reads its live rrsets."""
    with app.app_context():
        api = (f"{Setting().get('pdns_api_url')}"
               f'/api/v1/servers/localhost/zones/{ZONE}.')
        headers = {'X-API-Key': Setting().get('pdns_api_key')}
    response = client.post(
        '/api/v1/pdnsadmin/zones', headers=basic_auth_admin_headers,
        json={'name': f'{ZONE}.', 'kind': 'NATIVE',
              'nameservers': ['ns1.example.org.']})
    assert response.status_code == 201, response.data

    def rrsets():
        zone_data = requests.get(api, headers=headers, timeout=10).json()
        return {(r['name'], r['type']): [x['content'] for x in r['records']]
                for r in zone_data['rrsets']}

    yield rrsets

    response = client.delete(f'/api/v1/pdnsadmin/zones/{ZONE}.',
                             headers=basic_auth_admin_headers)
    assert response.status_code == 204, response.data


def test_settings_discovery(client, zone):
    response = client.get(f'/dc/v2/{ZONE}/settings')

    assert response.status_code == 200
    assert response.json['providerId'] == 'example.com'
    assert response.json['urlSyncUX'].endswith('/dc/sync/')
    assert client.get('/dc/v2/missing.example/settings').status_code == 404


def test_template_discovery_keeps_key_order(client, template_folder):
    response = client.get(
        f'/dc/v2/domainTemplates/providers/{PROVIDER}/services/{SERVICE}')

    assert response.status_code == 200
    assert list(json.loads(response.data)) == list(TEMPLATE)


def test_template_editor_keeps_key_order(app, client, template_folder):
    login(app, client)
    page = client.get(
        f'/dc/admin/templates/providers/{PROVIDER}/services/{SERVICE}')

    assert page.status_code == 200
    embedded = re.search(r"JSON\.parse\('(\{.*\})'\), null, 2",
                         page.get_data(as_text=True))[1]
    template = json.loads(embedded)
    assert list(template) == list(TEMPLATE)
    assert [list(r) for r in template['records']] == [
        list(r) for r in TEMPLATE['records']]


def test_apply_requires_login(client, template_folder):
    response = client.get(APPLY_URL)
    assert response.status_code == 302
    assert response.location.endswith('/login')


def test_admin_template_pages_render(app, client, template_folder):
    login(app, client)

    for path, expected in (
        ('/dc/admin/templates', PROVIDER),
        (f'/dc/admin/templates/providers/{PROVIDER}/services/{SERVICE}',
         'id="param_ip"'),
        ('/dc/admin/templates/new', 'id="jsoneditor"'),
        ('/admin/setting/basic', 'dc_template_folder'),
    ):
        response = client.get(path)
        body = response.get_data(as_text=True)
        assert response.status_code == 200, path
        assert expected in body, path
        # Navigation entry added by the Domain Connect integration
        assert '<p>Domain Connect Templates</p>' in body, path


def test_free_editor_creates_a_reusable_test_link(app, client,
                                                  template_folder,
                                                  monkeypatch):
    monkeypatch.setitem(app.config, 'DC_APPLY_STATE_HMAC_KEY', '00' * 32)
    page = client.get(FREE_EDITOR_URL)
    assert page.status_code == 200

    response = client.post(FREE_EDITOR_URL, data={
        '_csrf_token': csrf_token(page),
        '_template': json.dumps(TEMPLATE),
        '_test_template': 'true',
        '_testdata': '{}',
        'domain': 'example.com',
        'host': '',
        'ip': '192.0.2.7',
    })
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert '192.0.2.7' in body
    assert '_sip._tcp.voip' in body

    token = unescape(re.search(r"_testStateToken = '([^']+)'", body)[1])
    reopened = client.get(FREE_EDITOR_URL, query_string={'token': token})
    assert '192.0.2.7' in reopened.get_data(as_text=True)
    assert 'Saved at:' in reopened.get_data(as_text=True)

    updated = client.post('/dc/free/update_testdata_token', json={
        'token': token,
        'testdata': {'tests': {}},
        '_csrf_token': csrf_token(reopened),
    })
    assert updated.status_code == 200, updated.data
    assert 'token=' in updated.json['url']


def test_apply_redirects_to_login_and_back_with_parameters(app, client,
                                                           template_folder):
    url = f'{APPLY_URL}?domain={ZONE}&ip=192.0.2.8'
    response = client.get(url)
    assert response.status_code == 302
    assert response.location.endswith('/login')

    assert login(app, client).status_code == 302
    assert client.get('/login').location.endswith(url)


def test_apply_template_to_zone(app, client, template_folder, zone,
                                monkeypatch):
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', True)
    login(app, client)

    preview = client.get(
        f'{APPLY_URL}?domain={ZONE}&ip=192.0.2.8'
        '&redirect_uri=https://service.test/done&state=abc')
    body = preview.get_data(as_text=True)
    assert preview.status_code == 200
    assert 'Domain Connect error' not in body
    assert '192.0.2.8' in body
    assert (f'{ZONE}.', 'A') not in zone()

    finalize = unescape(re.search(r'href="([^"]+apply-finalize[^"]+)"', body)[1])
    result = client.get(finalize)
    body = result.get_data(as_text=True)
    assert result.status_code == 200
    assert 'Domain Connect error' not in body
    assert 'https://service.test/done?state=abc' in unescape(body)

    records = zone()
    assert records[(f'{ZONE}.', 'A')] == ['192.0.2.8']
    assert records[(f'{ZONE}.', 'MX')] == ['10 mail.example.net.']
    assert records[(f'{ZONE}.', 'TXT')] == ['"hello"']
    assert records[(f'_sip._tcp.voip.{ZONE}.', 'SRV')] == ['10 20 443 sip.example.net.']
    assert records[(f'{ZONE}.', 'NS')] == ['ns1.example.org.']

    # The history entry written by the apply must be renderable.
    assert client.get('/admin/history').status_code == 200
    table = client.get('/admin/history_table')
    assert table.status_code == 200
    assert 'Apply Domain Connect template' in table.get_data(as_text=True)
    with app.app_context():
        entry = History.query.filter(
            History.msg.like('Apply Domain Connect template%')).one()
        assert {'add_rrsets', 'del_rrsets'} <= json.loads(entry.detail).keys()


def test_apply_to_unknown_zone_is_not_found(app, client, template_folder):
    login(app, client)
    assert client.get(
        f'{APPLY_URL}?domain=missing.example&ip=192.0.2.8').status_code == 404


def test_apply_tracks_template_ownership_in_comments(app, client,
                                                     template_folder, zone,
                                                     monkeypatch):
    from powerdnsadmin.lib.dc_ownership import parse_dc_comment, record_id
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', True)
    with app.app_context():
        api = (f"{Setting().get('pdns_api_url')}"
               f'/api/v1/servers/localhost/zones/{ZONE}.')
        headers = {'X-API-Key': Setting().get('pdns_api_key')}

    def comments(name, rtype):
        rrsets = requests.get(api, headers=headers, timeout=10).json()['rrsets']
        return next(r['comments'] for r in rrsets
                    if r['name'] == name and r['type'] == rtype)

    def apply(ip):
        preview = client.get(f'{APPLY_URL}?domain={ZONE}&ip={ip}')
        body = preview.get_data(as_text=True)
        assert 'Domain Connect error' not in body, body
        finalize = unescape(re.search(r'href="([^"]+apply-finalize[^"]+)"', body)[1])
        body = client.get(finalize).get_data(as_text=True)
        assert 'Domain Connect error' not in body, body
        return re.search(r'_dc_instance=([^&]+)', finalize)[1]

    login(app, client)
    instance = apply('192.0.2.8')

    dc = [c for c in comments(f'{ZONE}.', 'A') if c['account'] == 'domainconnect']
    assert len(dc) == 1
    ownership = parse_dc_comment(dc[0]['content'])
    entries = ownership[record_id(f'{ZONE}.', 'A', '192.0.2.8')]
    assert [(e['providerId'], e['serviceId']) for e in entries] == [(PROVIDER, SERVICE)]
    # The instance id is the one chosen for the consent screen
    assert entries[0]['id'] == instance
    srv = [c for c in comments(f'_sip._tcp.voip.{ZONE}.', 'SRV')
           if c['account'] == 'domainconnect']
    assert record_id(f'_sip._tcp.voip.{ZONE}.', 'SRV', '10 20 443 sip.example.net.') \
        in parse_dc_comment(srv[0]['content'])

    # Re-applying the template replaces its records
    apply('192.0.2.9')
    assert zone()[(f'{ZONE}.', 'A')] == ['192.0.2.9']
    dc = [c for c in comments(f'{ZONE}.', 'A') if c['account'] == 'domainconnect']
    ownership = parse_dc_comment(dc[0]['content'])
    assert list(ownership) == [record_id(f'{ZONE}.', 'A', '192.0.2.9')]
    entries = ownership[record_id(f'{ZONE}.', 'A', '192.0.2.9')]
    assert [(e['providerId'], e['serviceId']) for e in entries] == [(PROVIDER, SERVICE)]

    # The ownership comment is not shown as a record comment
    page = client.get(f'/domain/{ZONE}')
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert '&#34;records&#34;' not in body and '"records"' not in body

    # The zone page lists the applied template above the records
    templates = body.split('id="dc-zone-templates"', 1)[1].split('id="zone-editor-card"', 1)[0]
    assert f'<span title="{PROVIDER}" data-bs-toggle="tooltip">Example Provider</span>' \
        in templates
    assert f'<span title="{SERVICE}" data-bs-toggle="tooltip">Website</span>' in templates

    # and the owners of each record in the record table, ids on hover
    table = body.split('id="tbl_records"', 1)[1].split('</table>', 1)[0]
    assert '<th>Owner</th>' in table
    # one header cell per column, or the owner column has no header
    head, body_rows = table.split('</thead>', 1)
    first_row = body_rows.split('</tr>', 1)[0]
    assert len(re.findall(r'<th[\s>]', head)) == len(re.findall(r'<td[\s>]', first_row))
    badge = (f'title="{PROVIDER}/{SERVICE}, instance {entries[0]["id"]}" '
             'data-bs-toggle="tooltip">Example Provider: Website</span>')
    rows = [r for r in table.split('<tr')[2:]]
    a_row = next(r for r in rows if '192.0.2.9' in r)
    assert badge in a_row
    ns_row = next(r for r in rows if '>NS<' in r)
    assert 'data-bs-toggle' not in ns_row


def test_apply_without_template_tracking_writes_no_ownership(app, client,
                                                             template_folder,
                                                             zone, monkeypatch):
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', False)
    with app.app_context():
        api = (f"{Setting().get('pdns_api_url')}"
               f'/api/v1/servers/localhost/zones/{ZONE}.')
        headers = {'X-API-Key': Setting().get('pdns_api_key')}
    login(app, client)

    preview = client.get(f'{APPLY_URL}?domain={ZONE}&ip=192.0.2.8')
    body = preview.get_data(as_text=True)
    assert 'Domain Connect error' not in body
    finalize = unescape(re.search(r'href="([^"]+apply-finalize[^"]+)"', body)[1])
    assert 'Domain Connect error' not in client.get(finalize).get_data(as_text=True)

    assert zone()[(f'{ZONE}.', 'A')] == ['192.0.2.8']
    rrsets = requests.get(api, headers=headers, timeout=10).json()['rrsets']
    assert not [c for r in rrsets for c in r['comments']
                if c['account'] == 'domainconnect']
    page = client.get(f'/domain/{ZONE}').get_data(as_text=True)
    assert 'id="dc-zone-templates"' not in page
    assert '<th>Owner</th>' not in page


def test_apply_preview_shows_changed_records(app, client, template_folder,
                                             zone, monkeypatch):
    monkeypatch.setitem(app.config, 'DC_TRACK_TEMPLATES', True)
    with app.app_context():
        api = (f"{Setting().get('pdns_api_url')}"
               f'/api/v1/servers/localhost/zones/{ZONE}.')
        headers = {'X-API-Key': Setting().get('pdns_api_key')}
    response = requests.patch(api, headers=headers, timeout=10, json={'rrsets': [{
        'name': f'{ZONE}.', 'type': 'MX', 'ttl': 600, 'changetype': 'REPLACE',
        'records': [{'content': '20 mx.old.example.', 'disabled': False}]}]})
    assert response.status_code == 204, response.text
    login(app, client)

    body = client.get(f'{APPLY_URL}?domain={ZONE}&ip=192.0.2.8').get_data(as_text=True)
    assert 'Domain Connect error' not in body
    changed = body.split('id="dc_changed_records"', 1)[1].split('Records to delete', 1)[0]
    assert '<del class="text-danger">20 mx.old.example</del>' in changed
    assert '<ins class="text-success">10 mail.example.net</ins>' in changed
    deleted = body.split('Records to delete', 1)[1].split('id="dc_current_zone"', 1)[0]
    assert 'mx.old.example' not in deleted

    # A record not owned by a template changes: the details are shown, the
    # zones are hidden, the template operations come first, Apply comes last
    assert 'class="collapse show" id="dc_record_details"' in body
    assert 'class="collapse" id="dc_current_zone"' in body
    assert 'class="collapse" id="dc_final_zone"' in body
    assert body.index('id="dc_templates"') < body.index('id="dc_record_changes"') \
        < body.index('id="dc_current_zone"') < body.index('id="dc_apply"')
    templates = body.split('id="dc_templates"', 1)[1].split('id="dc_record_changes"', 1)[0]
    assert 'Added' in templates
    assert f'<span title="{PROVIDER}" data-bs-toggle="tooltip">Example Provider</span>' \
        in templates
    assert f'<span title="{SERVICE}" data-bs-toggle="tooltip">Website</span>' in templates

    # The result page shows the same zone table as the preview
    def final_zone(page):
        return re.search(r'<table[^>]*id="tbl_dc_final_zone".*?</table>', page, re.S)[0]
    finalize = unescape(re.search(r'href="([^"]+apply-finalize[^"]+)"', body)[1])
    result = client.get(finalize).get_data(as_text=True)
    assert 'Domain Connect error' not in result
    assert final_zone(result) == final_zone(body)
    assert '<th>Owner</th>' in final_zone(result)
    # Owners are named by the template's provider and service names, the ids
    # (with the instance id chosen for the consent screen) are shown on hover
    instance = re.search(r'_dc_instance=([^&]+)', finalize)[1]
    assert (f'title="{PROVIDER}/{SERVICE}, instance {instance}" data-bs-toggle="tooltip">'
            'Example Provider: Website</span>') in final_zone(result)


def test_free_editor_keeps_entered_values_after_a_template_error(client,
                                                                template_folder):
    page = client.get(FREE_EDITOR_URL)
    broken = json.loads(json.dumps(TEMPLATE))
    broken['records'].append({'type': 'SPFM', 'host': '@', 'spfRules': 'inclde:x.example'})

    for template in (json.dumps(broken), '{"not": "closed"'):
        response = client.post(FREE_EDITOR_URL, data={
            '_csrf_token': csrf_token(page),
            '_template': template,
            '_test_template': 'true',
            '_testdata': '{}',
            'domain': 'kept.example',
            'host': 'sub',
            'ip': '192.0.2.77',
        })
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert 'Error parsing template variables' in body
        assert 'value="kept.example"' in body
        assert 'value="sub"' in body
        assert 'id="param_ip"' in body and 'value="192.0.2.77"' in body
