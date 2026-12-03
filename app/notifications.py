from .models import NotificationRecord, Message
import json
from fastapi import APIRouter, Depends, Request, Query, Header, HTTPException
from .integration import payload_digest
from . import notify_provider
from .errors import ServiceUnavailable
from .common import create_app, PREFIX, get_record
from .db import connect
from .errors import install_error_handlers
from .auth import allowed, deny, now
from .models import NotificationCreate, Severity, NType
from typing import Literal

app = install_error_handlers(create_app('Service 8: Notification and Alert Management'), PREFIX)
r = APIRouter(prefix=PREFIX+'/notifications', tags=['Notifications'])
read = allowed('admin','analyst','employee','auditor')

def ownership(user, owner_id, request):
    if user['role'] in ('analyst','employee') and user['id'] != owner_id:
        deny(user,request)

@r.post('', status_code=201, summary='Create notification', description='Administrator or authenticated administrator service session creates a user alert. Optional Idempotency-Key prevents duplicate delivery; payload mismatch returns 409.', response_model=NotificationRecord)
def create(body: NotificationCreate, idempotency_key: str | None = Header(None, min_length=1, max_length=100), user=Depends(allowed('admin'))):
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        digest = payload_digest(body.model_dump())
        if idempotency_key:
            receipt = db.execute('SELECT * FROM notification_receipts WHERE event_id=?', (idempotency_key,)).fetchone()
            if receipt:
                if receipt['payload_hash'] != digest:
                    raise HTTPException(409, 'Idempotency key was already used for another notification')
                return json.loads(receipt['response_json'])
        get_record(db,'users',body.user_id)
        fields=body.model_dump()
        fields['created_at']=now()
        cursor=db.execute(f'INSERT INTO notifications({",".join(fields)}) VALUES({",".join("?" for _ in fields)})',tuple(fields.values()))
        record = get_record(db,'notifications',cursor.lastrowid)
        # Sprint II: critical alerts are also queued for the external provider, in the same transaction.
        notify_provider.queue_delivery(db, record)
        if idempotency_key:
            db.execute('INSERT INTO notification_receipts VALUES(?,?,?)', (idempotency_key, digest, json.dumps(record)))
        return record

@r.get('/user/{user_id}', summary='Retrieve user notifications', description='Analysts and employees may access only their own notifications. Administrators and auditors may read across users. Existing recipients with no alerts return an empty array.', response_model=list[NotificationRecord])
def by_user(user_id: int, request: Request, user=Depends(read), limit: int=Query(100,ge=1,le=500), offset: int=Query(0,ge=0)):
    ownership(user,user_id,request)
    with connect() as db:
        get_record(db,'users',user_id)
        return [dict(x) for x in db.execute('SELECT * FROM notifications WHERE user_id=? ORDER BY id LIMIT ? OFFSET ?',(user_id,limit,offset))]

@r.get('/search', summary='Search notifications', description='Filter by user, type, severity and read status. Analysts are restricted to their own records; employees cannot search.', response_model=list[NotificationRecord])
def search(request: Request, user_id: int | None=Query(None,gt=0), notification_type: NType | None=None, severity: Severity | None=None, status: Literal['Unread','Read'] | None=None, user=Depends(allowed('admin','analyst','auditor')), limit: int=Query(100,ge=1,le=500), offset: int=Query(0,ge=0)):
    if user['role']=='analyst':
        if user_id is not None:
            ownership(user,user_id,request)
        user_id=user['id']
    filters={'user_id':user_id,'notification_type':notification_type,'severity':severity,'status':status}
    filters={k:v for k,v in filters.items() if v is not None}
    where=' AND '.join(k+'=?' for k in filters) or '1=1'
    with connect() as db:
        return [dict(x) for x in db.execute(f'SELECT * FROM notifications WHERE {where} ORDER BY id LIMIT ? OFFSET ?',(*filters.values(),limit,offset))]

# ------------------------------------------------------------------ Sprint II: third-party provider

DELIVERY_FIELDS = ('id, notification_id, channel, recipient, status, attempts, provider_message_id, last_error, '
                   'next_attempt_at, created_at, updated_at')


@r.post('/deliveries/dispatch', summary='Send due provider deliveries',
        description='Sprint II. Administrator sends every due e-mail delivery to the external provider once: '
                    'delivered, scheduled for retry with backoff, or failed after the attempt limit (a rejected API '
                    'key fails immediately). 503 when the provider credentials are not configured.')
def dispatch_deliveries(user=Depends(allowed('admin'))):
    try:
        return notify_provider.dispatch()
    except notify_provider.ProviderNotConfigured:
        raise ServiceUnavailable('The notification provider is not configured on this deployment', retry_after=60,
                                 dependency='notification provider')


@r.get('/deliveries', summary='Provider delivery status',
       description='Sprint II. Administrators and auditors see each critical notification\'s external delivery: '
                   'status, attempts, provider message id and the last error category (never response bodies or keys).')
def deliveries(status: Literal['Pending','Retrying','Delivered','Failed'] | None = None,
               user=Depends(allowed('admin','auditor'))):
    with connect() as db:
        if status:
            rows = db.execute(f'SELECT {DELIVERY_FIELDS} FROM notification_deliveries WHERE status=? ORDER BY id', (status,))
        else:
            rows = db.execute(f'SELECT {DELIVERY_FIELDS} FROM notification_deliveries ORDER BY id')
        return [dict(row) for row in rows]


@r.get('/{id}/deliveries', summary='Delivery status of one notification',
       description='Sprint II. The owner, administrators and auditors see whether this alert reached the provider.')
def notification_deliveries(id: int, request: Request, user=Depends(read)):
    with connect() as db:
        record = get_record(db, 'notifications', id)
        rows = [dict(row) for row in db.execute(f'SELECT {DELIVERY_FIELDS} FROM notification_deliveries '
                                                'WHERE notification_id=?', (id,))]
    ownership(user, record['user_id'], request)
    return rows


@r.get('/{id}', summary='Retrieve notification', description='Returns a notification after role and ownership checks, or 404 for an invalid identifier.', response_model=NotificationRecord)
def retrieve(id: int, request: Request, user=Depends(read)):
    with connect() as db:
        record=get_record(db,'notifications',id)
    ownership(user,record['user_id'],request)
    return record

@r.put('/{id}/read', summary='Mark notification read', description='Administrator or owning analyst/employee marks read. Repeated calls preserve the first read timestamp. Auditors cannot mutate.', response_model=NotificationRecord)
def mark_read(id: int, request: Request, user=Depends(allowed('admin','analyst','employee'))):
    with connect() as db:
        record=get_record(db,'notifications',id)
    ownership(user,record['user_id'],request)
    with connect() as db:
        db.execute("UPDATE notifications SET status='Read', read_date=COALESCE(read_date,?) WHERE id=?",(now(),id))
        return get_record(db,'notifications',id)

@r.delete('/{id}', summary='Delete notification', description='Administrator only. Idempotency receipts remain so retries do not recreate deleted alerts.', response_model=Message)
def delete(id: int, user=Depends(allowed('admin'))):
    with connect() as db:
        get_record(db,'notifications',id)
        db.execute('DELETE FROM notifications WHERE id=?',(id,))
    return {'message':'Notification deleted'}

app.include_router(r)
