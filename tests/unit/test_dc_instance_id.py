import uuid

import pytest

from powerdnsadmin.routes.domainconnect import _instance_id

USED = '6f1c2b1e-58a4-4b8e-9a51-1f0f3c1d2e3f'
OWNERSHIP = {'r1': [{'preExisting': True}, {'id': USED, 'providerId': 'p', 'serviceId': 's'}]}


def test_the_requested_instance_id_is_kept():
    requested = str(uuid.uuid4())
    assert _instance_id(requested, OWNERSHIP) == requested


@pytest.mark.parametrize('requested', [None, '', 'not-a-uuid', USED])
def test_a_missing_invalid_or_used_instance_id_is_replaced(requested):
    instance_id = _instance_id(requested, OWNERSHIP)
    assert instance_id not in (requested, USED)
    uuid.UUID(instance_id)


def test_the_signed_query_string_excludes_the_parameters_of_the_finalize_link(app):
    from powerdnsadmin.routes.domainconnect import extract_domain_connect_params
    query = 'domain=a.com&ip=1&_dc_instance=x&groupId=g1,g2&sig=s%2B&key=k&_csrf=c'
    with app.test_request_context(f'/apply?{query}'):
        group_ids, query_string = extract_domain_connect_params({'groupId': 'g1,g2'})
    assert group_ids == ['g1', 'g2']
    assert query_string == 'domain=a.com&ip=1&groupId=g1,g2&sig=s%2B&key=k'
