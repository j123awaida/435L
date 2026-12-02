"""Service 3 — Hassan Nasrallah. Sequential lifecycle and scoped investigations."""
import json
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from .auth import allowed, deny, now
from .common import create_app, get_record
from .db import connect
from .errors import install_error_handlers
from .health import install_health_checks, outbox_check
from .models import Message
from .sprint123_models import (PREFIX, Assignment, FavoriteCreate, FavoriteRecord, IncidentCreate, IncidentDetail,
                               IncidentRecord, NoteCreate, NoteRecord, StatusChange)

app = install_error_handlers(create_app('Service 3: Incident Management — Hassan Nasrallah', PREFIX), PREFIX)
install_health_checks(app, PREFIX, ['incidents', 'investigation_notes', 'assets', 'users', 'notification_outbox', 'favorites'],
                      {'notification_outbox': outbox_check})
r = APIRouter(prefix=PREFIX + '/incidents', tags=['Incidents'])
read = allowed('admin', 'analyst', 'employee', 'auditor')

def visible(record, user):
    return (user['role'] in ('admin', 'auditor') or
            user['role'] == 'employee' and record['reporter_id'] == user['id'] or
            user['role'] == 'analyst' and record['assigned_analyst_id'] == user['id'])

def check_access(id, request, user):
    with connect() as db:
        record = get_record(db, 'incidents', id)
    if not visible(record, user):
        deny(user, request, 'Access is limited to submitted or assigned incidents')
    return record

@r.post('', status_code=201, response_model=IncidentRecord, summary='Report incident', description='Administrator/employee only. Employees must report as themselves. Asset and reporter must exist; status starts Open.')
def create(body: IncidentCreate, request: Request, user=Depends(allowed('admin', 'employee'))):
    if user['role'] == 'employee' and body.reporter_id != user['id']:
        deny(user, request, 'Employees must report incidents as themselves')
    with connect() as db:
        reporter = get_record(db, 'users', body.reporter_id)
        if reporter['account_status'] != 'Active':
            raise HTTPException(400, 'Reporter must have an active account')
        get_record(db, 'assets', body.asset_id)
        fields = body.model_dump() | {'created_at': now()}
        cursor = db.execute('INSERT INTO incidents(' + ','.join(fields) + ') VALUES(' + ','.join('?' for _ in fields) + ')', tuple(fields.values()))
        return get_record(db, 'incidents', cursor.lastrowid)

@r.get('', response_model=list[IncidentRecord], summary='List visible incidents', description='Administrator/auditor see all; employees see submitted incidents and analysts see assigned incidents. Paginated.')
def list_incidents(user=Depends(read), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    clause, params = '1=1', ()
    if user['role'] == 'analyst':
        clause, params = 'assigned_analyst_id=?', (user['id'],)
    elif user['role'] == 'employee':
        clause, params = 'reporter_id=?', (user['id'],)
    with connect() as db:
        return [dict(row) for row in db.execute('SELECT * FROM incidents WHERE ' + clause + ' ORDER BY id LIMIT ? OFFSET ?', (*params, limit, offset))]

@r.get('/{id}', response_model=IncidentDetail, summary='Retrieve incident and notes', description='Applies reporter/assigned-analyst ownership checks. Employees can track their incident status; private investigation notes are returned only to security staff/auditors.')
def retrieve(id: int, request: Request, user=Depends(read)):
    record = check_access(id, request, user)
    with connect() as db:
        record['investigation_notes'] = [] if user['role'] == 'employee' else [dict(row) for row in db.execute('SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY id', (id,))]
    return record

@r.put('/{id}/assign', response_model=IncidentRecord, summary='Assign incident to analyst', description='Administrator only. Requires an active analyst. Commits the assignment, audit entry and retriable Service 8 notification together.')
def assign(id: int, body: Assignment, user=Depends(allowed('admin'))):
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        old = get_record(db, 'incidents', id)
        analyst = get_record(db, 'users', body.analyst_id)
        if analyst['role'] != 'analyst' or analyst['account_status'] != 'Active':
            raise HTTPException(400, 'Assigned user must be an active security analyst')
        if old['status'] == 'Closed':
            raise HTTPException(409, 'Closed incidents cannot be reassigned')
        if old['assigned_analyst_id'] != body.analyst_id:
            db.execute('UPDATE incidents SET assigned_analyst_id=? WHERE id=?', (body.analyst_id, id))
            db.execute('INSERT INTO audit_logs(user_id,action,description,severity,related_service,created_at) VALUES(?,?,?,?,?,?)',
                       (user['id'], 'Incident assigned', f'Incident {id} assigned to analyst {body.analyst_id}', 'Information', app.title, now()))
            payload = {'user_id': body.analyst_id, 'title': f'Incident assigned: {old["title"]}'[:2000],
                       'message': f'Investigate incident {id}: {old["description"]}'[:2000],
                       'notification_type': 'Incident Assignment', 'severity': old['severity']}
            db.execute('INSERT INTO notification_outbox(event_id,payload_json,created_at) VALUES(?,?,?)', (str(uuid.uuid4()), json.dumps(payload, sort_keys=True), now()))
        return get_record(db, 'incidents', id)

@r.put('/{id}/status', response_model=IncidentRecord, summary='Advance incident lifecycle', description='Administrator/assigned analyst only. Open → Under Investigation → Mitigated → Resolved → Closed, one step per request. Resolution date is server-generated and preserved.')
def status(id: int, body: StatusChange, request: Request, user=Depends(allowed('admin', 'analyst'))):
    check_access(id, request, user)
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        old = get_record(db, 'incidents', id)
        if not visible(old, user):
            # Assignment may have changed between the precheck and transaction.
            denied = True
        else:
            denied = False
            states = ['Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed']
            index = states.index(old['status'])
            if body.status != old['status']:
                if index == len(states) - 1 or body.status != states[index + 1]:
                    raise HTTPException(409, 'Incident must advance one lifecycle step at a time')
                db.execute('UPDATE incidents SET status=?,resolution_date=? WHERE id=?', (body.status, now() if body.status == 'Resolved' else old['resolution_date'], id))
            result = get_record(db, 'incidents', id)
    if denied:
        deny(user, request, 'Incident is no longer assigned to this analyst')
    return result

@r.post('/{id}/notes', status_code=201, response_model=NoteRecord, summary='Add investigation note', description='Administrator/assigned analyst only. Author and timestamp come from the authenticated session and server. Closed incidents reject new notes.')
def notes(id: int, body: NoteCreate, request: Request, user=Depends(allowed('admin', 'analyst'))):
    check_access(id, request, user)
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        old = get_record(db, 'incidents', id)
        denied = not visible(old, user)
        if not denied:
            if old['status'] == 'Closed':
                raise HTTPException(409, 'Closed incidents cannot receive new notes')
            cursor = db.execute('INSERT INTO investigation_notes(incident_id,analyst_id,content,created_at) VALUES(?,?,?,?)', (id, user['id'], body.content, now()))
            result = get_record(db, 'investigation_notes', cursor.lastrowid)
    if denied:
        deny(user, request, 'Incident is no longer assigned to this analyst')
    return result

# ---------------------------------------------------------------- Sprint II: saved investigations

favorites = APIRouter(prefix=PREFIX + '/favorites', tags=['Saved investigations'])
FAVORITE_SELECT = '''SELECT f.*,
 CASE f.item_type WHEN 'incident' THEN i.title ELSE a.name END AS title,
 CASE f.item_type WHEN 'incident' THEN i.status ELSE p.status END AS status,
 CASE f.item_type WHEN 'incident' THEN i.severity ELSE p.criticality END AS severity
 FROM favorites f
 LEFT JOIN incidents i ON f.item_type='incident' AND i.id=f.item_id
 LEFT JOIN assets a ON f.item_type='asset' AND a.id=f.item_id
 LEFT JOIN asset_profiles p ON f.item_type='asset' AND p.asset_id=f.item_id'''


def check_item_access(db, body, request, user):
    """A user may only bookmark what they are allowed to see (the same rules as retrieval)."""
    if body.item_type == 'incident':
        record = get_record(db, 'incidents', body.item_id)
        if not visible(record, user):
            deny(user, request, 'You may only save incidents you reported or are assigned to')
        return
    get_record(db, 'assets', body.item_id)
    if user['role'] == 'employee':
        deny(user, request, 'Employees cannot save assets')
    if user['role'] == 'analyst' and not db.execute('SELECT 1 FROM incidents WHERE asset_id=? AND assigned_analyst_id=?',
                                                    (body.item_id, user['id'])).fetchone():
        deny(user, request, 'Analysts may only save assets related to their assigned incidents')


@favorites.post('', status_code=201, response_model=FavoriteRecord, summary='Save an incident or asset',
                description='Sprint II. Bookmark an incident or asset for later review, with an optional note. The '
                            'item must exist (404) and be visible to the caller (403). Saving it twice returns 409.')
def add_favorite(body: FavoriteCreate, request: Request, user=Depends(read)):
    with connect() as db:
        check_item_access(db, body, request, user)
        exists = db.execute('SELECT 1 FROM favorites WHERE user_id=? AND item_type=? AND item_id=?',
                            (user['id'], body.item_type, body.item_id)).fetchone()
        if exists:
            raise HTTPException(409, 'This item is already in your saved investigations')
        cursor = db.execute('INSERT INTO favorites(user_id,item_type,item_id,note,created_at) VALUES(?,?,?,?,?)',
                            (user['id'], body.item_type, body.item_id, body.note, now()))
        return dict(db.execute(FAVORITE_SELECT + ' WHERE f.id=?', (cursor.lastrowid,)).fetchone())


@favorites.get('', response_model=list[FavoriteRecord], summary='List my saved investigations',
               description='Sprint II. Only the caller\'s own bookmarks, newest first, with the current title, status '
                           'and severity of each item. Filter by item_type.')
def list_favorites(item_type: str | None = Query(None, pattern='^(incident|asset)$'), user=Depends(read),
                   limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    clause, params = ('f.user_id=?', [user['id']])
    if item_type:
        clause += ' AND f.item_type=?'
        params.append(item_type)
    with connect() as db:
        return [dict(row) for row in db.execute(FAVORITE_SELECT + ' WHERE ' + clause + ' ORDER BY f.id DESC LIMIT ? OFFSET ?',
                                                (*params, limit, offset))]


@favorites.delete('/{id}', response_model=Message, summary='Remove a saved investigation',
                  description='Sprint II. Only the owner may remove a bookmark (403 otherwise); unknown id returns 404.')
def remove_favorite(id: int, request: Request, user=Depends(read)):
    with connect() as db:
        record = get_record(db, 'favorites', id)
        if record['user_id'] != user['id']:
            deny(user, request, 'You can only remove your own saved investigations')
        db.execute('DELETE FROM favorites WHERE id=?', (id,))
    return {'message': 'Saved investigation removed'}


app.include_router(r)
app.include_router(favorites)
