"""Mock third-party e-mail/SMS provider used by Service 8 (Joseph Awaida, Sprint II).

Behaves like a real messaging API so Service 8's delivery code is exercised end to end:
    POST /v1/messages   Authorization: Bearer <key>  -> 202 {"message_id", "status": "queued"}
                        wrong or missing key           -> 401
                        failure mode "unavailable"     -> 503
    GET  /v1/messages   messages received so far (same key)
    PUT  /v1/mode       {"mode": "normal" | "unavailable"} switches the failure simulation

The expected key comes from MOCK_PROVIDER_API_KEY (never hard-coded in the image).
Messages are kept in memory: this is a test double, not a store.
"""
import os
import secrets
from datetime import datetime, timezone
from typing import Literal
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title='Mock notification provider (Sprint II test double)', version='1.0.0')
MESSAGES = []
STATE = {'mode': os.getenv('MOCK_PROVIDER_MODE', 'normal')}


class Message(BaseModel):
    channel: str
    to: str
    subject: str
    body: str


class Mode(BaseModel):
    mode: Literal['normal', 'unavailable']


def authorize(authorization):
    expected = os.getenv('MOCK_PROVIDER_API_KEY')
    supplied = (authorization or '').removeprefix('Bearer ')
    if not expected or not secrets.compare_digest(supplied, expected):
        raise HTTPException(401, 'Invalid API key')


@app.post('/v1/messages', status_code=202)
def send(message: Message, authorization: str | None = Header(default=None),
         idempotency_key: str | None = Header(default=None, alias='Idempotency-Key')):
    authorize(authorization)
    if STATE['mode'] == 'unavailable':
        raise HTTPException(503, 'Provider temporarily unavailable')
    for existing in MESSAGES:
        if idempotency_key and existing['idempotency_key'] == idempotency_key:
            return {'message_id': existing['message_id'], 'status': 'queued'}
    record = message.model_dump() | {'message_id': 'msg_' + secrets.token_hex(6), 'idempotency_key': idempotency_key,
                                     'received_at': datetime.now(timezone.utc).isoformat()}
    MESSAGES.append(record)
    return {'message_id': record['message_id'], 'status': 'queued'}


@app.get('/v1/messages')
def received(authorization: str | None = Header(default=None)):
    authorize(authorization)
    return MESSAGES


@app.put('/v1/mode')
def set_mode(mode: Mode, authorization: str | None = Header(default=None)):
    authorize(authorization)
    STATE['mode'] = mode.mode
    return STATE


@app.get('/health')
def health():
    return {'status': 'ok', 'mode': STATE['mode']}
