import copy
import json
from functools import wraps
from importlib.metadata import PackageNotFoundError, version
from json import JSONDecodeError
from urllib.parse import urljoin
from base64 import b64encode
from flask import (
    Blueprint, g, request, abort, current_app, make_response, jsonify,
    url_for, render_template, redirect
)
from flask_login import current_user

from ..models.base import db
from ..models import (
    Setting, Domain, Record, RecordEntry
)
from ..lib import utils, helper
from ..lib.domainconnect_schema import (
    DomainConnectSettingsSchema,
)
from ..lib.dc_utils import *
from ..lib.dc_ownership import record_id, zone_ownership
from ..lib.dc_apply_view import apply_view, owner_badges, zone_templates
from ..lib.dc_version import read_release_version

from ..lib.errors import (
    StructuredException,
    DomainNotExists, DomainAlreadyExists, DomainAccessForbidden,
    RequestIsNotJSON, ApiKeyCreateFail, ApiKeyNotUsable, NotEnoughPrivileges,
    AccountCreateFail, AccountUpdateFail, AccountDeleteFail,
    AccountCreateDuplicate, AccountNotExists,
    UserCreateFail, UserCreateDuplicate, UserUpdateFail, UserDeleteFail,
    UserUpdateFailEmail,
)
from ..decorators import (
    is_json, can_access_domain
)
from flask_login import login_required
from domainconnectzone import InvalidTemplate
from domainconnectzone.v2 import (
    DomainConnect, DomainConnectTemplates, edit_records, remove_template)

from flask_wtf.csrf import generate_csrf, validate_csrf
import secrets
import uuid
import string

DEFAULT_TEMPLATE = {
    "providerId": "<Enter providerId>",
    "providerName": "<Enter providerName>",
    "serviceId": "<Enter serviceId>",
    "serviceName": "<Enter serviceName>",
    "version": 1,
    "logoUrl": "<Enter logoUrl>",
    "description": "<Enter description>",
    "variableDescription": "<Enter variableDescription>",
    "syncBlock": False,
    "syncPubKeyDomain": "<Enter syncPubKeyDomain>",
    "syncRedirectDomain": "<Enter syncRedirectDomain>",
    "warnPhishing": True,
    "hostRequired": False,
    "records": [
        {
            "type": "A",
            "host": "@",
            "pointsTo": "1.1.1.1",
            "ttl": 3600
        },
        {
            "type": "A",
            "host": "@",
            "pointsTo": "%a%",
            "ttl": 3600
        },
        {
            "type": "CNAME",
            "host": "www",
            "pointsTo": "@",
            "ttl": 3600
        },
        {
            "type": "CNAME",
            "host": "sub",
            "pointsTo": "%sub%.mydomain.com",
            "ttl": 3600
        },
        {
            "type": "CNAME",
            "host": "%cnamehost%",
            "pointsTo": "%sub%.mydomain.com",
            "ttl": 3600
        },
        {
            "type": "TXT",
            "host": "@",
            "data": "%txt%",
            "ttl": 3600
        },
        {
            "type": "SPFM",
            "host": "@",
            "spfRules": "include:spf.mydomain.com"
        },
        {
            "type": "MX",
            "host": "@",
            "pointsTo": "mail.mydomain.com",
            "priority": 0,
            "ttl": 3600
        },
        {
            "type": "MX",
            "host": "@",
            "pointsTo": "%mx%",
            "priority": 0,
            "ttl": 3600
        },
        {
            "type": "SRV",
            "service": "_sip",
            "protocol": "_tcp",
            "port": 443,
            "weight": 20,
            "priority": 10,
            "name": "@",
            "target": "%target%",
            "ttl": 3600
        }
    ]
}

dc_api_bp = Blueprint('domainconnect', __name__, url_prefix='/dc')

dc_settings_schema = DomainConnectSettingsSchema()


def _library_version():
    try:
        return version('domainconnectzone')
    except PackageNotFoundError:
        return None


# Version of the installed Domain Connect library, shown in the footer of the
# online editor (base_open.html)
DC_LIBRARY_VERSION = _library_version()


@dc_api_bp.context_processor
def inject_dc_library_version():
    return {'DC_LIBRARY_VERSION': DC_LIBRARY_VERSION}


_release_version = {}


@dc_api_bp.app_context_processor
def inject_dc_release_version():
    """The release version of the Domain Connect edition
    (``lib/dc_version.py``, e.g. ``1.0.0+pda.2026.08.1``) for every page:
    footers of base.html and base_open.html. None if it cannot be read."""
    if 'value' not in _release_version:
        try:
            _release_version['value'] = read_release_version(current_app.root_path)
        except (RuntimeError, ValueError) as e:
            current_app.logger.warning(f'Cannot read the Domain Connect release version: {e}')
            _release_version['value'] = None
    return {'DC_RELEASE_VERSION': _release_version['value']}

redir_template_records = [
   {'type': 'A', 'pointsTo': '127.0.0.1', 'ttl': 600},
   {'type': 'AAAA', 'pointsTo': '::1', 'ttl': 600}
]

@dc_api_bp.before_request
def before_request():
    # Check site is in maintenance mode
    maintenance = Setting().get('maintenance')
    if (
            maintenance and current_user.is_authenticated and
            current_user.role.name not in [
        'Administrator', 'Operator'
    ]
    ):
        return make_response(
            jsonify({
                "status": False,
                "msg": "Site is in maintenance mode"
            }))


def operator_role_or_allow_user_manage_dc_templates_required(f):
    """
    Grant access if user is in Operator role or higher
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not(Setting().get('allow_user_manage_dc_templates') or current_user.role.name in ['Administrator', 'Operator']):
            abort(403)
        return f(*args, **kwargs)

    return decorated_function


'''
@api_bp.route('/pdnsadmin/zones', methods=['GET'])
@api_basic_auth
def api_login_list_zones():
    if current_user.role.name not in ['Administrator', 'Operator']:
        domain_obj_list = get_user_domains()
    else:
        domain_obj_list = Domain.query.all()

    domain_obj_list = [] if domain_obj_list is None else domain_obj_list
    return jsonify(domain_schema.dump(domain_obj_list)), 200
'''


@dc_api_bp.route('/', methods=['GET'])
def dc_api_root():
    return jsonify({}), 404


@dc_api_bp.route('/sync/', methods=['GET'])
def dc_sync_ux_root():
    return jsonify({}), 404


@dc_api_bp.route('/v2/<string:domain_name>/settings', methods=['GET'])
def dc_api_settings(domain_name):
    current_app.logger.debug(f'/settings for {domain_name}')
    domain = db.session.query(Domain).filter(Domain.name == domain_name).first()
    current_app.logger.debug(f'Domain found: {domain}')

    if not domain:
        return "{}", 404

    settings = {
        "providerId": Setting().get('dc_provider_id'),
        "providerName": Setting().get('dc_provider_name'),
        "providerDisplayName": Setting().get('dc_provider_display_name'),
        "urlSyncUX": url_for('domainconnect.dc_sync_ux_root', _external=True),
        #        "urlAsyncUX": "https://domainconnect.virtucondomains.com", //async not supported for now
        "urlAPI": url_for('domainconnect.dc_api_root', _external=True),
        "width": 750,
        "height": 750,
        "urlControlPanel": url_for("domain.domain", domain_name=domain_name, _external=True)
    }

    return jsonify(dc_settings_schema.dump(settings))


@dc_api_bp.route('/v2/domainTemplates/providers/<string:provider_id>/services/<string:service_id>', methods=['GET'])
def dc_template_discovery(provider_id, service_id):
    try:
        # TODO: protect provider_id and service_id so that path traversal won't be possible
        dc = DomainConnect(provider_id, service_id, Setting().get('dc_template_folder'),
                           redir_template_records=redir_template_records)
    except Exception as e:
        return jsonify({"error": type(e).__name__, "error_message": f"{e}"}), 404
    return jsonify(dc.data)


@dc_api_bp.route('/sync/v2/domainTemplates/providers/<string:provider_id>/services/<string:service_id>/apply',
                 methods=['GET'])
@login_required
def dc_sync_ux_apply(provider_id, service_id):
    domain_name = request.args.get('domain')
    # no host parameter: the domain itself, '' for the library (None would not
    # match the template's previous instance on a re-apply)
    host = request.args.get('host') or ''
    params = dict(request.args)
    # params['fqdn'] = domain_name if host is None else f"{host}.{domain_name}"
    current_app.logger.debug(f"Apply args: {params}")
    return dc_sync_ux_apply_do(provider_id, service_id, domain_name=domain_name, host=host, params=params)


def load_records(rrsets):
    records = []
    records_allow_to_edit = Setting().get_supported_record_types(Setting.ZONE_TYPE_FORWARD)

    # Render the "records" to display in HTML datatable
    #
    # BUG: If we have multiple records with the same name
    # and each record has its own comment, the display of
    # [record-comment] may not consistent because PDNS API
    # returns the rrsets (records, comments) has different
    # order than its database records.
    # TODO:
    #   - Find a way to make it consistent, or
    #   - Only allow one comment for that case
    for r in rrsets:
        if r['type'] in records_allow_to_edit:
            r_name = r['name'].rstrip('.')

            # If it is reverse zone and pretty_ipv6_ptr setting
            # is enabled, we reformat the name for ipv6 records.
            if Setting().get('pretty_ipv6_ptr') and r[
                'type'] == 'PTR' and 'ip6.arpa' in r_name and '*' not in r_name:
                r_name = dns.reversename.to_address(
                    dns.name.from_text(r_name))

            # Create the list of records in format that
            # PDA jinja2 template can understand.
            index = 0
            for record in r['records']:
                if (len(r['comments']) > index):
                    c = r['comments'][index]['content']
                else:
                    c = ''
                record_entry = RecordEntry(
                    name=r_name,
                    type=r['type'],
                    status='Disabled' if record['disabled'] else 'Active',
                    ttl=r['ttl'],
                    data=record['content'],
                    comment=c,
                    is_allowed_edit=True)
                index += 1
                records.append(record_entry)
    return records


def dc_can_access_domain(domain_name):
    domain = Domain.query.filter(Domain.name == domain_name).first()

    if current_user.role.name not in ['Administrator', 'Operator']:
        if not domain:
            return False
        valid_access = Domain(id=domain.id).is_valid_access(
            current_user.id)
        if not valid_access:
            return False

    return True


# Query parameter of the finalize link that carries the template instance id
# chosen for the consent screen, so that finalize applies exactly what was shown
DC_INSTANCE_PARAM = '_dc_instance'


def _instance_id(requested, ownership):
    """The template instance id for an apply: ``requested`` (from the finalize
    link) if it is a uuid not used yet in the zone, else a new uuid."""
    try:
        requested = str(uuid.UUID(requested)) if requested else None
    except ValueError:
        requested = None
    used = {e.get('id') for entries in ownership.values() for e in entries or []}
    return requested if requested and requested not in used else str(uuid.uuid4())


def _compute_apply(provider_id, service_id, domain_name, host, params, instance_id=None):
    """Load the zone and the template and compute the apply. Returns a dict
    with domain, records, dc (template), tracking, instance_id, result
    (ApplyResult or None), view (DcApplyView or None) and dc_error.

    ``instance_id`` is the template instance id to use (see _instance_id); the
    library keeps the previous one on a group re-apply."""
    domain = Domain.query.filter(Domain.name == domain_name).first()
    if not domain:
        abort(404)

    group_ids, query_string = extract_domain_connect_params(params)

    # Query domain's rrsets from PowerDNS API
    rrsets = Record().get_rrsets(domain.name)
    # API server might be down, misconfigured
    if not rrsets:
        abort(500)
    records = load_records(rrsets)
    tracking = Setting().get('dc_track_templates')
    ownership = zone_ownership(rrsets) if tracking else {}
    dc_records = transform_records_to_dc_format(domain_name, records, ownership)
    current_app.logger.debug(f'transformed RRs: {dc_records}')

    dc = load_dc_template(provider_id, service_id)
    instance_id = _instance_id(instance_id, ownership)
    state = {'domain': domain, 'records': records, 'dc': dc, 'tracking': tracking,
             'instance_id': instance_id, 'result': None, 'view': None, 'dc_error': None,
             'names': {'providerName': dc.data.get('providerName'),
                       'serviceName': dc.data.get('serviceName')}}
    try:
        result = dc.apply_template(dc_records, domain_name, host, params,
                                   group_ids=group_ids,
                                   query_string=query_string,
                                   multi_aware=tracking,
                                   unique_id=instance_id)
        current_app.logger.debug(f'template apply result: {result}')
        state['result'] = result
        state['view'] = apply_view(domain_name, records, ownership, apply_result_changes(result),
                                   provider_id, service_id, host, tracking,
                                   template_names(dc))
    except Exception as e:
        state['dc_error'] = f'[{type(e).__name__}] {e}'
    return state


def _apply_page_context(provider_id, service_id, state):
    return {
        'domain': state['domain'],
        'current_user': current_user,
        'providerId': provider_id,
        'providerName': state['names'].get('providerName') or provider_id,
        'serviceId': service_id,
        'serviceName': state['names'].get('serviceName') or service_id,
        'dc_error': state['dc_error'],
        'view': state['view'],
        'dc_remove': state.get('remove', False),
    }


@can_access_domain
def dc_sync_ux_apply_do(provider_id, service_id, domain_name, host, params):
    current_app.logger.debug(f'dc_sync_ux_apply_do {provider_id} {service_id} {domain_name} {params}')
    params.pop(DC_INSTANCE_PARAM, None)
    state = _compute_apply(provider_id, service_id, domain_name, host, params)
    query_string = strip_query_param(request.query_string.decode('ascii'), DC_INSTANCE_PARAM)
    return render_template('dc_apply_step1.html',
                           **_apply_page_context(provider_id, service_id, state),
                           dc_finalize_link=f'{url_for("domainconnect.dc_sync_ux_apply_finalize", provider_id=provider_id, service_id=service_id)}'
                                            f'?{query_string}'
                                            f'&{DC_INSTANCE_PARAM}={state["instance_id"]}'
                                            f'&_csrf={generate_csrf()}'
                           )


def extract_domain_connect_params(params):
    """Return the group ids and the query string of the apply request.

    The query string is passed on as received, with ``sig`` and ``key``, so
    that the library can verify the signature over it. Only ``_csrf`` and
    ``_dc_instance``, which the finalize link adds, are removed.
    """
    group_ids = params['groupId'].split(',') if params.get('groupId') else None
    query_string = strip_query_param(
        strip_query_param(request.query_string.decode('utf-8'), '_csrf'), DC_INSTANCE_PARAM)
    return group_ids, query_string


def template_names(applied=None):
    """``(providerId, serviceId) -> {'providerName', 'serviceName'}`` from the
    templates in the template folder (None for a template that is not there),
    and from ``applied``, the template being applied, if given."""
    names = {}

    def lookup(provider_id, service_id):
        key = (provider_id, service_id)
        if key not in names:
            names[key] = None
            if applied is not None and \
                    key == (applied.data.get('providerId'), applied.data.get('serviceId')):
                data = applied.data
            else:
                try:
                    data = DomainConnect(provider_id, service_id,
                                         Setting().get('dc_template_folder'),
                                         redir_template_records=redir_template_records).data
                except Exception:
                    data = None
            if data:
                names[key] = {'providerName': data.get('providerName'),
                              'serviceName': data.get('serviceName')}
        return names[key]
    return lookup


def dc_zone_page_context(domain, rrsets, records):
    """Template variables of the Domain Connect parts of the zone page
    (``templates/dc_zone_macros.html``): with template tracking on,
    ``dc_templates`` (the templates applied to the zone) and ``dc_owners``
    (the owner badges of each entry of ``records``, in order)."""
    if not Setting().get('dc_track_templates'):
        return {'dc_templates': [], 'dc_owners': []}
    ownership = zone_ownership(rrsets)
    names = template_names()
    return {
        'dc_templates': zone_templates(ownership, names),
        # by the record as shown; an IPv6 PTR name shown as an address
        # (pretty_ipv6_ptr) gets no badge
        'dc_owners': [owner_badges(ownership.get(record_id(r.name, r.type, r.data)), names)
                      for r in records],
    }


def load_dc_template(provider_id, service_id):
    try:
        return DomainConnect(provider_id, service_id, Setting().get('dc_template_folder'),
                             redir_template_records=redir_template_records)
    except InvalidTemplate as e:
        current_app.logger.warning(f'Cannot load template {provider_id}/{service_id}: {e}')
        abort(404)


@dc_api_bp.route('/sync/v2/domainTemplates/providers/<string:provider_id>/services/<string:service_id>/apply-finalize',
                 methods=['GET'])
@login_required
def dc_sync_ux_apply_finalize(provider_id, service_id):
    domain_name = request.args.get('domain')
    host = request.args.get('host') or ''
    csrf = request.args.get('_csrf')
    current_app.logger.debug(f"csrf: {csrf}")
    params = dict(request.args)
    params.pop('_csrf', None)
    try:
        validate_csrf(csrf)
    except:
        return redirect(url_for('domainconnect.dc_sync_ux_apply', provider_id=provider_id,
                                service_id=service_id, **params))
    return dc_sync_ux_apply_do_finalize(provider_id, service_id, domain_name=domain_name, host=host, params=params)


@can_access_domain
def dc_sync_ux_apply_do_finalize(provider_id, service_id, domain_name, host, params):
    current_app.logger.debug(f'dc_sync_ux_apply_do_finalize {provider_id} {service_id} {domain_name} {params}')
    params = dict(params)
    instance_id = params.pop(DC_INSTANCE_PARAM, None)
    state = _compute_apply(provider_id, service_id, domain_name, host, params, instance_id)
    if state['result'] is not None:
        try:
            result = state['result']
            dc_comments = dc_comments_for_zone(domain_name, result.final) \
                if state['tracking'] else None
            apply_dc_template_to_zone(domain_name, apply_result_to_pdns_format(domain_name, result),
                                      provider_id, service_id, host, current_user.username,
                                      state['domain'].id, dc_comments=dc_comments)
        except Exception as e:
            state['dc_error'] = f'[{type(e).__name__}] {e}'

    return render_template('dc_apply_step2.html',
                           **_apply_page_context(provider_id, service_id, state),
                           dc_redirect_link=add_query_params(
                               params["redirect_uri"],
                               dict(filter(lambda val: val[0] == "state", params.items()))
                           ) if "redirect_uri" in params else None
                           )


# Removing a template from a zone (zone page, Domain Connect templates card)

def _zone_with_ownership(domain_name):
    """The zone's records (RecordEntry), its ownership map and its records
    in the zone-record model with ids and ``_dc2``."""
    rrsets = Record().get_rrsets(domain_name)
    # API server might be down, misconfigured
    if not rrsets:
        abort(500)
    records = load_records(rrsets)
    ownership = zone_ownership(rrsets)
    return records, ownership, transform_records_to_dc_format(domain_name, records, ownership)


def _template_args():
    return (request.args.get('providerId', ''), request.args.get('serviceId', ''),
            request.args.get('host', ''))


def _compute_remove(domain_name, provider_id, service_id, host):
    """Compute the removal of a template (all its instances on ``host``) from
    a zone; a state dict as _compute_apply returns."""
    domain = Domain.query.filter(Domain.name == domain_name).first()
    if not domain or not Setting().get('dc_track_templates'):
        abort(404)
    records, ownership, dc_records = _zone_with_ownership(domain.name)
    names = template_names()
    state = {'domain': domain, 'records': records, 'tracking': True, 'remove': True,
             'result': None, 'view': None, 'dc_error': None,
             'names': names(provider_id, service_id) or {}}
    applied = {(t['providerId'], t['serviceId'], t['host']) for t in zone_templates(ownership)}
    if (provider_id, service_id, host) not in applied:
        state['dc_error'] = (f'The template {provider_id}/{service_id} is not applied '
                             f'to host {host or "@"} of this zone')
        return state
    try:
        result = remove_template(dc_records, provider_id, service_id, host)
        current_app.logger.debug(f'template remove result: {result}')
        state['result'] = result
        state['view'] = apply_view(domain.name, records, ownership, apply_result_changes(result),
                                   provider_id, service_id, host, True, names)
    except Exception as e:
        state['dc_error'] = f'[{type(e).__name__}] {e}'
    return state


@dc_api_bp.route('/zone/<path:domain_name>/templates/remove', methods=['GET'])
@login_required
@can_access_domain
def dc_zone_template_remove(domain_name):
    """Confirmation screen of a template removal."""
    provider_id, service_id, host = _template_args()
    state = _compute_remove(domain_name, provider_id, service_id, host)
    return render_template('dc_apply_step1.html',
                           **_apply_page_context(provider_id, service_id, state),
                           dc_finalize_link=url_for(
                               'domainconnect.dc_zone_template_remove_finalize',
                               domain_name=domain_name, providerId=provider_id,
                               serviceId=service_id, host=host, _csrf=generate_csrf()))


@dc_api_bp.route('/zone/<path:domain_name>/templates/remove-finalize', methods=['GET'])
@login_required
@can_access_domain
def dc_zone_template_remove_finalize(domain_name):
    """Remove a template, as shown on the confirmation screen."""
    provider_id, service_id, host = _template_args()
    try:
        validate_csrf(request.args.get('_csrf'))
    except Exception:
        return redirect(url_for('domainconnect.dc_zone_template_remove', domain_name=domain_name,
                                providerId=provider_id, serviceId=service_id, host=host))
    state = _compute_remove(domain_name, provider_id, service_id, host)
    if state['result'] is not None:
        try:
            result = state['result']
            apply_dc_template_to_zone(domain_name, apply_result_to_pdns_format(domain_name, result),
                                      provider_id, service_id, host, current_user.username,
                                      state['domain'].id,
                                      dc_comments=dc_comments_for_zone(domain_name, result.final),
                                      remove=True)
        except Exception as e:
            state['dc_error'] = f'[{type(e).__name__}] {e}'
    return render_template('dc_apply_step2.html',
                           **_apply_page_context(provider_id, service_id, state),
                           dc_redirect_link=None)


# Records added and removed by hand in the zone editor (routes/domain.record_apply)

# Set in the editor's save request (JSON) to remove the templates that need a
# record the user removed or changed; otherwise only the user's changes are
# saved and the templates stay applied
DC_CASCADE_PARAM = '_dc_cascade'


def _editor_records(domain_name, submitted_records):
    """``{record id: submitted record}`` and the zone-record model records
    (with ids) of the records the zone editor submitted, converted as
    Record.apply converts them."""
    record = Record()
    by_id, dc_records = {}, []
    for submitted in submitted_records:
        entries = load_records(record.build_rrsets(domain_name, [copy.deepcopy(submitted)]))
        for entry in entries:
            dc_record = transform_record_to_dc_format(domain_name, entry)
            if dc_record['id'] not in by_id:
                by_id[dc_record['id']] = submitted
                dc_records.append(dc_record)
    return by_id, dc_records


def _hand_edit(domain_name, submitted_records, cascade):
    """The library's edit (EditResult) of the records the user removed and
    added in the zone editor, and ``{record id: submitted record}``; None
    without template tracking, ownership in the zone or a record change.

    :raises: what edit_records raises (e.g. InvalidData)
    """
    if not Setting().get('dc_track_templates'):
        return None, None
    _, ownership, current = _zone_with_ownership(domain_name)
    if not ownership:
        return None, None
    submitted, dc_records = _editor_records(domain_name, submitted_records)
    current_ids = {r['id'] for r in current}
    remove = [r['id'] for r in current if r['id'] not in submitted]
    add = [{k: v for k, v in r.items() if k != 'id'} for r in dc_records
           if r['id'] not in current_ids]
    if not remove and not add:
        return None, None
    result = edit_records(current, remove=remove, add=add, cascade=cascade, conflicts='none')
    current_app.logger.debug(f'hand edit result: {result}')
    return result, submitted


def dc_record_edit(domain_name, submitted_records, jdata):
    """Hook of the zone editor's save (routes/domain.record_apply): returns
    the records to save and the Domain Connect comments for Record.apply.

    With template tracking, the ownership follows the library's edit: with
    ``_dc_cascade`` set in ``jdata``, the templates that need a record the
    user removed are removed too (their other records go), else only the
    user's changes are saved. Without tracking, or if the library cannot
    process the zone, the records are saved as submitted."""
    cascade = bool(jdata.get(DC_CASCADE_PARAM))
    try:
        result, submitted = _hand_edit(domain_name, submitted_records, cascade)
    except Exception as e:
        current_app.logger.warning(f'Domain Connect cannot process the record changes: {e}')
        return submitted_records, None
    if result is None:
        return submitted_records, None
    if cascade:
        submitted_records = dc_records_to_save(domain_name, result.final, submitted)
    return submitted_records, dc_comments_for_zone(domain_name, result.final)


@dc_api_bp.route('/zone/<path:domain_name>/edit-check', methods=['POST'])
@login_required
@can_access_domain
def dc_zone_edit_check(domain_name):
    """Which templates the zone editor's changes (``{'record': [...]}``, as
    for /domain/<name>/apply) would break: ``{'templates': [...], 'records':
    [...]}``, the instances that need a removed record and the other records
    that removing them deletes or changes. Empty if none."""
    jdata = request.get_json(silent=True) or {}
    empty = jsonify({'templates': [], 'records': []})
    try:
        result, submitted = _hand_edit(domain_name, jdata.get('record') or [], cascade=True)
    except Exception as e:
        current_app.logger.warning(f'Domain Connect cannot check the record changes: {e}')
        return empty
    if result is None or not result.removed_instances:
        return empty
    names = template_names()
    templates = []
    for instance in result.removed_instances:
        n = names(instance.get('providerId'), instance.get('serviceId')) or {}
        templates.append({'providerId': instance.get('providerId'),
                          'serviceId': instance.get('serviceId'),
                          'providerName': n.get('providerName') or instance.get('providerId'),
                          'serviceName': n.get('serviceName') or instance.get('serviceId'),
                          'host': instance.get('host') or '', 'id': instance.get('id')})
    # records the user kept that go with the templates
    changes = apply_result_changes(result)
    records = [dict(transform_record_to_pdns_format(domain_name, r), change='delete')
               for r in changes.deleted if r.get('id') in submitted]
    records += [dict(transform_record_to_pdns_format(domain_name, after), change='change',
                     before_data=transform_record_to_pdns_format(domain_name, before)['data'])
                for before, after in changes.changed if before.get('id') in submitted]
    # records the removal writes (e.g. an SPF record rebuilt without the
    # templates' rules): created by the library, not submitted by the user
    for r in changes.created:
        pdns = transform_record_to_pdns_format(domain_name, r, fqdn=True)
        if record_id(pdns['name'], pdns['type'], pdns['data']) not in submitted:
            records.append(dict(transform_record_to_pdns_format(domain_name, r), change='add'))
    return jsonify({'templates': templates, 'records': records})


@dc_api_bp.route('/admin/templates', methods=['GET'])
@dc_api_bp.route('/admin/templates/list', methods=['GET'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
def templates():
    current_app.jinja_env.globals.update(can_access_domain=dc_can_access_domain)
    templlist = DomainConnectTemplates(template_path=Setting().get('dc_template_folder'))
    return render_template('dc_template.html', templates=templlist.templates)


@dc_api_bp.route('/admin/templates/schema', methods=['GET'])
def template_schema():
    templlist = DomainConnectTemplates(template_path=Setting().get('dc_template_folder'))
    if templlist.schema is not None:
        return templlist.schema
    else:
        return abort(404)


@dc_api_bp.route('/admin/templates/providers/<string:provider_id>/services/<string:service_id>', methods=['POST'])
@dc_api_bp.route('/admin/templates/new', methods=['POST'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
def template_edit_post(provider_id=None, service_id=None):
    return template_edit_post_intern(provider_id=provider_id, service_id=service_id)


def _submitted_variables(templ):
    """The variables, groups and group variables to show after a template
    error, so that the values the user entered are kept: the variables of the
    template with the submitted values if the template is valid JSON (templ
    not None), otherwise the submitted values as they are."""
    submitted = {k: v for k, v in request.form.items()
                 if not k.startswith('_') and k != 'group'}
    submitted.setdefault('domain', '')
    submitted.setdefault('host', '')
    if templ is None:
        return submitted, [], {}
    try:
        variables = DomainConnectTemplates.get_variable_names(templ, request.form)
    except Exception:
        variables = submitted
    try:
        groups = DomainConnectTemplates.get_group_ids(templ)
        group_variables = {g: DomainConnectTemplates.get_variable_names(templ, request.form, g)
                           for g in groups}
    except Exception:
        groups, group_variables = [], {}
    return variables, groups, group_variables


def template_edit_post_intern(provider_id=None, service_id=None, free_editor=False):
    current_app.jinja_env.globals.update(can_access_domain=dc_can_access_domain)
    result = None
    error = None
    templateerror = None
    apply_state_token = None
    variables = {}
    groups = []
    group_variables = {}
    templ = templ = {
        "providerId": None,
        "serviceId": None,
        "records": []
    }
    try:
        _testdata_raw = request.form.get("_testdata", "{}")
        try:
            testdata = json.loads(_testdata_raw)
        except (ValueError, TypeError):
            testdata = {}
    except Exception:
        testdata = {}
    parsed = False
    try:
        templ = json.loads(request.form["_template"])
        parsed = isinstance(templ, dict)
        templlist = DomainConnectTemplates(template_path=Setting().get('dc_template_folder'))
        templlist.validate_template(templ)
        try:
            variables = DomainConnectTemplates.get_variable_names(templ, request.form)
        except InvalidTemplate as tex:
            templateerror = f"{tex}"
        groups=DomainConnectTemplates.get_group_ids(templ)
        group_variables = {}
        for g in groups:
            group_variables[g] = DomainConnectTemplates.get_variable_names(templ, request.form, g)
        if request.form["_test_template"] == "true":
            try:
                templlist.validate_template(templ)
                _zone_records = []
                _domain = request.form["domain"]
                _host = request.form["host"]
                _group_ids = request.form.getlist('group')
                _ignore_signature = True
                _multi_aware = True
                _host_norm = _host.rstrip('.')
                _domain_norm = _domain.rstrip('.')
                if _host_norm == _domain_norm or _host_norm.endswith('.' + _domain_norm):
                    raise ValueError(
                        f"host '{_host}' must not contain the domain '{_domain}'; "
                        f"use only the subdomain portion (e.g. 'foo' instead of 'foo.{_domain_norm}')"
                    )
                dc = DomainConnect(templ["providerId"], templ["serviceId"], template=templ,
                                   redir_template_records=redir_template_records)
                dc_apply_result = dc.apply_template(zone_records=_zone_records, domain=_domain,
                                                    host=_host,
                                                    group_ids=_group_ids,
                                                    params=request.form,
                                                    ignore_signature=_ignore_signature,
                                                    multi_aware=_multi_aware)
                dc_apply_result = apply_result_to_lists(dc_apply_result)
                result = transform_records_to_pdns_format(_domain, dc_apply_result[2], True)
                apply_state_token = encode_apply_state(
                    template=templ,
                    zone_records=_zone_records,
                    domain=_domain,
                    host=_host,
                    group_ids=_group_ids,
                    params={k: v for k, v in request.form.to_dict(flat=False).items()
                            if not k.startswith('_')},
                    ignore_signature=_ignore_signature,
                    multi_aware=_multi_aware,
                    dc_apply_result=[dc_apply_result[0], dc_apply_result[1], dc_apply_result[2]],
                    testdata=testdata,
                )
            except Exception as e:
                error = f"{e}"
    except JSONDecodeError as jex:
        templateerror = f"Invalid JSON format: {jex}"
    except Exception as gex:
        templateerror = f"Template validation error: {gex}"
    if templateerror:
        variables, groups, group_variables = _submitted_variables(templ if parsed else None)
    return render_template('dc_template_edit.html', new=service_id is None or provider_id is None,
                           template_raw=request.form["_template"], template=templ,
                           params=variables,
                           groups=groups,
                           group_values=request.form.getlist('group'),
                           group_variables=group_variables,
                           records=result, error=error, templateerror=templateerror,
                           free_base_template=free_editor,
                           apply_state_token=apply_state_token,
                           testdata=testdata,
    )


@dc_api_bp.route('/admin/templates/providers/<string:provider_id>/services/<string:service_id>', methods=['GET'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
def template_edit(provider_id, service_id):
    current_app.jinja_env.globals.update(can_access_domain=dc_can_access_domain)
    template = load_dc_template(provider_id, service_id).data
    groups = DomainConnectTemplates.get_group_ids(template)
    group_variables = {}
    for g in groups:
        group_variables[g] = DomainConnectTemplates.get_variable_names(template, {}, g)
    testdata = {}
    testdata_param = request.args.get('testdata')
    if testdata_param:
        try:
            testdata = json.loads(testdata_param)
        except (ValueError, TypeError):
            pass
    return render_template('dc_template_edit.html', new=False, template=template,
                           params=DomainConnectTemplates.get_variable_names(template, {'domain': 'example.com'}),
                           groups=groups,
                           group_values=[],
                           group_variables=group_variables,
                           testdata=testdata)


@dc_api_bp.route("/free/templateedit", methods=['GET'])
def free_template_edit():
    current_app.jinja_env.globals.update(can_access_domain=lambda _: False)
    token = request.args.get('token')
    if token:
        try:
            state = decode_apply_state(token, False) # TODO: change it to true eventually
            template = state["template"]
            # params are stored as dict[str, list]; flatten to dict[str, str] for get_variable_names
            flat_params = {k: v[0] if isinstance(v, list) else v for k, v in state["params"].items()}
            groups = DomainConnectTemplates.get_group_ids(template)
            group_variables = {}
            for g in groups:
                group_variables[g] = DomainConnectTemplates.get_variable_names(template, flat_params, g)
            return render_template('dc_template_edit.html', new=True,
                                   template_raw=json.dumps(template, indent=2),
                                   template=template,
                                   params=DomainConnectTemplates.get_variable_names(template, flat_params),
                                   groups=groups,
                                   group_values=state["group_ids"],
                                   group_variables=group_variables,
                                   records=transform_records_to_pdns_format(
                                       state["domain"], state["dc_apply_result"][2]),
                                   apply_state_token=token,
                                   apply_state_saved_at=state.get("saved_at"),
                                   testdata=state.get("testdata", {}),
                                   free_base_template=True)
        except Exception as e:
            current_app.logger.warning(f"free_template_edit: invalid token: {e}")
    testdata = {}
    testdata_param = request.args.get('testdata')
    if testdata_param:
        try:
            testdata = json.loads(testdata_param)
        except (ValueError, TypeError):
            pass
    template = DEFAULT_TEMPLATE
    groups = DomainConnectTemplates.get_group_ids(template)
    group_variables = {}
    for g in groups:
        group_variables[g] = DomainConnectTemplates.get_variable_names(template, {}, g)
    return render_template('dc_template_edit.html', new=True, template=template,
                           params=DomainConnectTemplates.get_variable_names(template, {'domain': 'example.com'}),
                           groups=groups,
                           group_values=[],
                           group_variables=group_variables,
                           testdata=testdata,
                           free_base_template=True)


@dc_api_bp.route("/free/templateedit", methods=['POST'])
def free_template_edit_post():
    return template_edit_post_intern(free_editor=True)


@dc_api_bp.route("/free/update_testdata_token", methods=['POST'])
def free_update_testdata_token():
    try:
        token = request.json.get('token')
        testdata = request.json.get('testdata', {})
        state = decode_apply_state(token, True)
        state['testdata'] = testdata
        new_token = encode_apply_state(
            template=state['template'],
            zone_records=state['zone_records'],
            domain=state['domain'],
            host=state['host'],
            group_ids=state['group_ids'],
            params=state['params'],
            ignore_signature=state['ignore_signature'],
            multi_aware=state['multi_aware'],
            dc_apply_result=state['dc_apply_result'],
            testdata=testdata,
        )
        new_url = url_for('domainconnect.free_template_edit', token=new_token, _external=True)
        return jsonify({'token': new_token, 'url': new_url})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@dc_api_bp.route('/admin/templates/new', methods=['GET'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
def template_new():
    current_app.jinja_env.globals.update(can_access_domain=dc_can_access_domain)
    template = DEFAULT_TEMPLATE
    groups = DomainConnectTemplates.get_group_ids(template)
    group_variables = {}
    for g in groups:
        group_variables[g] = DomainConnectTemplates.get_variable_names(template, {}, g)
    testdata = {}
    testdata_param = request.args.get('testdata')
    if testdata_param:
        try:
            testdata = json.loads(testdata_param)
        except (ValueError, TypeError):
            pass
    return render_template('dc_template_edit.html', new=True, template=template,
                           params=DomainConnectTemplates.get_variable_names(template, {'domain': 'example.com'}),
                           groups=groups,
                           group_values=[],
                           group_variables=group_variables,
                           testdata=testdata)


@dc_api_bp.route('/admin/templates/providers/<string:provider_id>/services/<string:service_id>/save', methods=['POST'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
@is_json
def template_save(provider_id, service_id):
    templ = request.json["template"]
    if templ['providerId'] != provider_id or templ['serviceId'] != service_id:
        return jsonify({
                           "msg": f"ProviderId/ServiceId mismatch. Should have been: {provider_id} / {service_id}; "
                                  f"was {templ['providerId']} / {templ['serviceId']}"}), 403
    if not dc_can_access_domain(templ['providerId']):
        return jsonify({"msg": f"No access to domain {templ['providerId']}."}), 403

    current_app.logger.info(f'Template to save: {templ}')
    templlist = DomainConnectTemplates(template_path=Setting().get('dc_template_folder'))
    try:
        templlist.update_template(templ)
        return jsonify({"msg": f"Template {provider_id} / {service_id} saved successfully."}), 201
    except Exception as e:
        return jsonify({"msg": f"{e}"}), 500


@dc_api_bp.route('/admin/templates/new/save', methods=['POST'])
@operator_role_or_allow_user_manage_dc_templates_required
@login_required
@is_json
def template_save_new():
    templ = request.json["template"]

    current_app.logger.info(f'Template to save: {templ}')
    templlist = DomainConnectTemplates(template_path=Setting().get('dc_template_folder'))
    try:
        if not dc_can_access_domain(templ['providerId']):
            return jsonify({"msg": f"No access to domain {templ['providerId']}."}), 403
        templlist.create_template(templ)
        return jsonify({"msg": f"Template {templ['providerId']} / {templ['serviceId']} saved successfully.",
                        "nextUrl": url_for("domainconnect.template_edit", provider_id=templ['providerId'],
                                           service_id=templ['serviceId'])}), 201
    except Exception as e:
        return jsonify({"msg": f"{e}"}), 500
