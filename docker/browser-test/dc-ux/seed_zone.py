"""Create the demo zone ux-example.org in PowerDNS and sync it into PowerDNS-Admin."""
import requests
from powerdnsadmin import create_app
from powerdnsadmin.models.domain import Domain

API = 'http://pdns-server:8081/api/v1/servers/localhost'
H = {'X-API-Key': 'changeme'}
Z = 'ux-example.org.'


def rr(name, rtype, *contents, ttl=3600):
    return {'name': name, 'type': rtype, 'ttl': ttl,
            'records': [{'content': c, 'disabled': False} for c in contents]}


app = create_app()
with app.app_context():
    requests.delete(f'{API}/zones/{Z}', headers=H, timeout=10)
    r = requests.post(f'{API}/zones', headers=H, timeout=10, json={
        'name': Z, 'kind': 'Native', 'nameservers': ['ns1.ux-example.org.'],
        'rrsets': [
            rr(Z, 'A', '192.0.2.10'),
            rr('ns1.' + Z, 'A', '192.0.2.53'),
            rr('www.' + Z, 'CNAME', Z),
            rr(Z, 'MX', '10 mx.oldmail.example.'),
            rr(Z, 'TXT', '"v=spf1 include:_spf.oldmail.example ~all"',
               '"google-site-verification=abc123XYZ"'),
        ]})
    r.raise_for_status()
    Domain().update()
    print('zone created', r.status_code)
