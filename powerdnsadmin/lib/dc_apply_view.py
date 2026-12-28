"""What the Domain Connect apply screens show: the template operations, the
current zone and the zone after the apply, with record ownership."""
from collections import namedtuple

from .dc_ownership import record_id
from .dc_utils import transform_record_to_pdns_format

DcApplyView = namedtuple('DcApplyView', 'templates current_zone final_zone '
                                        'show_owner show_details')


def _owners(record):
    return record.get('_dc2') or []


def owner_badges(entries, template_names=None):
    """Badges of ``_dc2`` entries: ``{'text': ..., 'title': ...}``.

    The text names the template by its provider and service names, e.g.
    ``Mail Service: Hosted Mail``, when ``template_names(providerId,
    serviceId)`` returns them (a dict with ``providerName`` / ``serviceName``),
    else by the ids, e.g. ``mailservice.example/mail``. The title (shown on
    hover) holds the ids and the instance id. Both mention the host and group
    if there are any. A ``preExisting`` entry is ``pre-existing``.
    """
    badges = []
    for entry in entries or []:
        if entry.get('preExisting'):
            badges.append({'text': 'pre-existing',
                           'title': 'In the zone before a template took it over'})
            continue
        ids = f"{entry.get('providerId')}/{entry.get('serviceId')}"
        names = (template_names(entry.get('providerId'), entry.get('serviceId'))
                 if template_names else None) or {}
        if names.get('providerName') or names.get('serviceName'):
            text = (f"{names.get('providerName') or entry.get('providerId')}: "
                    f"{names.get('serviceName') or entry.get('serviceId')}")
        else:
            text = ids
        suffix = ''
        if entry.get('host'):
            suffix += f" (host {entry['host']})"
        if entry.get('groupId'):
            suffix += f" [group {entry['groupId']}]"
        title = ids + suffix
        if entry.get('id'):
            title += f", instance {entry['id']}"
        badges.append({'text': text + suffix, 'title': title})
    return badges


def _instance_key(entry):
    return entry.get('providerId'), entry.get('serviceId'), entry.get('host') or ''


def _template_keys(entry_lists):
    return {_instance_key(e) for entries in entry_lists for e in entries or []
            if not e.get('preExisting') and e.get('providerId')}


def _row(domain_name, record, status, template_names, before=None):
    pdns = transform_record_to_pdns_format(domain_name, record)
    row = dict(pdns, status=status, owners=owner_badges(_owners(record), template_names))
    if before is not None:
        old = transform_record_to_pdns_format(domain_name, before)
        row['before_ttl'] = old['ttl']
        row['before_data'] = old['data']
    return row


def _sort_key(row):
    name = row['name']
    return (name != '@', name, row['type'], row['data'])


def apply_view(domain_name, current_records, ownership, changes, provider_id, service_id,
               host, tracking, template_names=None):
    """Build the :class:`DcApplyView` of an apply.

    :param current_records: the zone's ``RecordEntry`` objects
    :param ownership: ``{record id: _dc2}`` of the current zone (empty if not tracking)
    :param changes: :class:`dc_utils.DcChanges` in the zone-record model (with ``_dc2``)
    :param template_names: ``(providerId, serviceId) -> {'providerName', 'serviceName'}``
        or None, for the owner badges (see :func:`owner_badges`)
    """
    # Current zone, with the owners of each record
    current_zone = []
    for record in current_records:
        entries = ownership.get(record_id(record.name, record.type, record.data), [])
        current_zone.append({'name': record.name, 'type': record.type, 'ttl': record.ttl,
                             'data': record.data, 'status': record.status,
                             'comment': record.comment,
                             'owners': owner_badges(entries, template_names)})

    # The zone after the apply: every final record marked added / changed /
    # unchanged (matched by owner name, type and data, unique in a zone), plus
    # the removed records
    def key(record):
        pdns = transform_record_to_pdns_format(domain_name, record)
        return pdns['name'], pdns['type'], pdns['data']

    created = {key(r) for r in changes.created}
    changed = {key(after): before for before, after in changes.changed}
    final_zone = []
    for record in changes.final:
        k = key(record)
        if k in created:
            final_zone.append(_row(domain_name, record, 'added', template_names))
        elif k in changed:
            final_zone.append(_row(domain_name, record, 'changed', template_names, changed[k]))
        else:
            final_zone.append(_row(domain_name, record, 'unchanged', template_names))
    final_zone += [_row(domain_name, record, 'removed', template_names) for record in changes.deleted]
    final_zone.sort(key=_sort_key)

    # Template operations
    applied = (provider_id, service_id, host or '')
    before_keys = _template_keys(ownership.values())
    after_keys = _template_keys(_owners(r) for r in changes.final)
    touched = _template_keys(
        [_owners(r) for r in changes.created + changes.deleted] +
        [_owners(r) for pair in changes.changed for r in pair])
    templates = []
    for key in sorted(before_keys | after_keys | {applied}):
        if key in before_keys and key in after_keys:
            if key != applied and key not in touched:
                continue
            operation = 'updated'
        elif key in before_keys:
            operation = 'removed'
        else:
            operation = 'added'
        names = (template_names(key[0], key[1]) if template_names else None) or {}
        templates.append({'providerId': key[0], 'serviceId': key[1], 'host': key[2],
                          'providerName': names.get('providerName') or key[0],
                          'serviceName': names.get('serviceName') or key[1],
                          'operation': operation, 'applied': key == applied})
    templates.sort(key=lambda t: (not t['applied'], t['operation'], t['providerId']))

    # The record changes in detail are only shown by default if the apply
    # removes or changes records that are not owned by templates only
    removed_or_changed = changes.deleted + [before for before, _ in changes.changed]
    show_details = bool(removed_or_changed) and not (tracking and all(
        _owners(r) and not any(e.get('preExisting') for e in _owners(r))
        for r in removed_or_changed))

    show_owner = any(row['owners'] for row in current_zone + final_zone)
    return DcApplyView(templates, current_zone, final_zone, show_owner, show_details)


def zone_templates(ownership, template_names=None):
    """The templates applied to a zone, from its ownership map ``{record id:
    _dc2}``: one entry per provider, service and host, with the names (ids if
    unknown), the group ids and the number of records it owns."""
    templates = {}
    for entries in ownership.values():
        for entry in entries or []:
            if entry.get('preExisting') or not entry.get('providerId'):
                continue
            key = _instance_key(entry)
            t = templates.setdefault(key, {'groups': set(), 'records': 0})
            t['records'] += 1
            if entry.get('groupId'):
                t['groups'].add(entry['groupId'])
    result = []
    for key, t in sorted(templates.items()):
        names = (template_names(key[0], key[1]) if template_names else None) or {}
        result.append({'providerId': key[0], 'serviceId': key[1], 'host': key[2],
                       'providerName': names.get('providerName') or key[0],
                       'serviceName': names.get('serviceName') or key[1],
                       'groups': sorted(t['groups']), 'records': t['records']})
    return result
