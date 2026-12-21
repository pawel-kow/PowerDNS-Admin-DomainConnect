import pytest
from domainconnectzone.v2 import DomainConnect

from powerdnsadmin.lib.dc_apply_view import apply_view, owner_badges, zone_templates
from powerdnsadmin.lib.dc_ownership import record_id
from powerdnsadmin.lib.dc_utils import apply_result_changes, transform_records_to_dc_format
from powerdnsadmin.models import RecordEntry

DOMAIN = 'example.com'
PROVIDER = 'exampleprovider.test'
MAIL = {'providerId': PROVIDER, 'serviceId': 'mail',
        'records': [{'type': 'MX', 'host': '@', 'pointsTo': 'mail.example.net',
                     'priority': 10, 'ttl': 600}]}
WEB = {'providerId': PROVIDER, 'serviceId': 'web',
       'records': [{'type': 'A', 'host': '@', 'pointsTo': '192.0.2.1', 'ttl': 600}]}


@pytest.fixture(autouse=True)
def app_context(app):
    with app.app_context():
        yield


def entry(name, type_, data, ttl=600):
    return RecordEntry(name=name, type=type_, status='Active', ttl=ttl,
                       data=data, comment='', is_allowed_edit=True)


def view_of(template, records, ownership, tracking=True, template_names=None):
    dc_records = transform_records_to_dc_format(DOMAIN, records, ownership)
    result = DomainConnect(template=template).apply_template(
        dc_records, DOMAIN, '', {}, multi_aware=tracking)
    return apply_view(DOMAIN, records, ownership, apply_result_changes(result),
                      template['providerId'], template['serviceId'], '', tracking,
                      template_names)


def owned_by(service, records):
    """Ownership of ``records`` (name, type, data) by an apply of ``service``."""
    return {record_id(n, t, d): [{'id': f'i-{service}', 'providerId': PROVIDER,
                                  'serviceId': service}]
            for n, t, d in records}


def texts(badges):
    return [b['text'] for b in badges]


def test_owner_badges_name_the_template_and_show_the_ids_on_hover():
    names = {('p', 's'): {'providerName': 'Provider', 'serviceName': 'Service'}}
    badges = owner_badges([
        {'preExisting': True},
        {'id': 'i1', 'providerId': 'p', 'serviceId': 's'},
        {'id': 'i2', 'providerId': 'p', 'serviceId': 's', 'host': 'www', 'groupId': 'g'},
        {'id': 'i3', 'providerId': 'q', 'serviceId': 't'},
    ], lambda provider, service: names.get((provider, service)))

    assert texts(badges) == ['pre-existing', 'Provider: Service',
                             'Provider: Service (host www) [group g]', 'q/t']
    assert [b['title'] for b in badges[1:]] == [
        'p/s, instance i1', 'p/s (host www) [group g], instance i2', 'q/t, instance i3']


def test_owner_badges_without_names_show_the_ids():
    assert texts(owner_badges([{'providerId': 'p', 'serviceId': 's'}])) == ['p/s']


@pytest.mark.parametrize('tracking', [True, False])
def test_adding_records_only_hides_the_details(tracking):
    view = view_of(MAIL, [entry('example.com', 'A', '192.0.2.9')], {}, tracking)

    # Without names (no template_names), the ids stand in for them
    assert view.templates == [{'providerId': PROVIDER, 'serviceId': 'mail', 'host': '',
                               'providerName': PROVIDER, 'serviceName': 'mail',
                               'operation': 'added', 'applied': True}]
    assert [(r['type'], r['status']) for r in view.final_zone] == [
        ('A', 'unchanged'), ('MX', 'added')]
    assert not view.show_details
    assert view.show_owner == tracking
    assert texts(view.final_zone[1]['owners']) == \
        ([f'{PROVIDER}/mail'] if tracking else [])


def test_changing_records_not_owned_by_templates_shows_the_details():
    view = view_of(MAIL, [entry('example.com', 'MX', '5 old.example.net.')], {})

    [row] = view.final_zone
    assert (row['status'], row['before_data'], row['data']) == \
        ('changed', '5 old.example.net', '10 mail.example.net')
    assert view.show_details


def test_replacing_records_of_another_template_hides_the_details_when_tracking():
    records = [entry('example.com', 'A', '192.0.2.9')]
    ownership = owned_by('web', [('example.com.', 'A', '192.0.2.9')])
    template = dict(WEB, serviceId='web2')

    view = view_of(template, records, ownership)

    assert [(t['serviceId'], t['operation']) for t in view.templates] == [
        ('web2', 'added'), ('web', 'removed')]
    # The library reports the replaced A record as a change
    assert [(r['before_data'], r['data'], r['status'], texts(r['owners']))
            for r in view.final_zone] == [
        ('192.0.2.9', '192.0.2.1', 'changed', [f'{PROVIDER}/web2'])]
    assert not view.show_details
    assert texts(view.current_zone[0]['owners']) == [f'{PROVIDER}/web']


def test_replacing_records_without_tracking_shows_the_details():
    view = view_of(WEB, [entry('example.com', 'A', '192.0.2.9')], {}, tracking=False)

    assert [t['operation'] for t in view.templates] == ['added']
    assert view.show_details
    assert not view.show_owner


def test_reapplying_a_template_updates_it():
    records = [entry('example.com', 'A', '192.0.2.1')]
    ownership = owned_by('web', [('example.com.', 'A', '192.0.2.1')])

    view = view_of(WEB, records, ownership)

    assert [(t['serviceId'], t['operation']) for t in view.templates] == [('web', 'updated')]
    assert not view.show_details


def test_templates_are_named_by_provider_and_service_names():
    records = [entry('example.com', 'A', '192.0.2.9')]
    ownership = owned_by('web', [('example.com.', 'A', '192.0.2.9')])
    names = {(PROVIDER, 'web2'): {'providerName': 'Example', 'serviceName': 'New web'}}

    view = view_of(dict(WEB, serviceId='web2'), records, ownership,
                   template_names=lambda p, s: names.get((p, s)))

    # A template that cannot be found (web) keeps its ids
    assert [(t['providerName'], t['serviceName'], t['operation']) for t in view.templates] == [
        ('Example', 'New web', 'added'), (PROVIDER, 'web', 'removed')]


def test_zone_templates_lists_each_applied_template_once():
    ownership = {
        'r1': [{'preExisting': True},
               {'id': 'a', 'providerId': PROVIDER, 'serviceId': 'mail'}],
        'r2': [{'id': 'a', 'providerId': PROVIDER, 'serviceId': 'mail'},
               {'id': 'b', 'providerId': PROVIDER, 'serviceId': 'web', 'host': 'www',
                'groupId': 'g2'}],
        'r3': [{'id': 'b', 'providerId': PROVIDER, 'serviceId': 'web', 'host': 'www',
                'groupId': 'g1'}],
        'r4': [{'preExisting': True}],
    }
    names = {(PROVIDER, 'mail'): {'providerName': 'Example', 'serviceName': 'Mail'}}

    assert zone_templates(ownership, lambda p, s: names.get((p, s))) == [
        {'providerId': PROVIDER, 'serviceId': 'mail', 'host': '', 'providerName': 'Example',
         'serviceName': 'Mail', 'groups': [], 'records': 2},
        {'providerId': PROVIDER, 'serviceId': 'web', 'host': 'www', 'providerName': PROVIDER,
         'serviceName': 'web', 'groups': ['g1', 'g2'], 'records': 2},
    ]
    assert zone_templates({'r4': [{'preExisting': True}]}) == []
