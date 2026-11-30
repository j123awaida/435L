"""Sprint II: consistent HTTP status codes and error bodies for Services 4–6 (Mohammad Nasrallah).

Every error leaving Services 4, 5 and 6 has the same JSON shape::

    {"status": "error", "code": 404, "error": "Not Found", "message": "Threat not found",
     "path": "/Mohammad-Nasrallah/threats/99", "request_id": "6f0c..."}

Status code policy (the Sprint II brief's table):

* **400** – the request itself is wrong: schema validation, malformed JSON, bad query values
  or a business rule on the input (for example a log that references an unknown user).
* **401** – no bearer token, or an invalid/expired one (raised by ``app.auth``).
* **403** – a valid user whose role does not permit the operation (raised by ``app.auth``).
* **404** – the requested record or route does not exist.
* **409** – kept from Sprint I for duplicate indicators and idempotency-key conflicts.
* **429** – a rate limit was exceeded (see ``app.ratelimit``).
* **500** – anything unexpected. The traceback is logged server-side with the request id; the
  client only receives the generic message and the id, never exception text, SQL or paths.
* **503** – a required dependency is temporarily unavailable: the shared database is locked or
  cannot be opened, or (Service 6) a source service is down and no fallback is possible.

The handlers are installed only on Mohammad's three applications so the behaviour of the
teammates' services is unchanged.
"""
import logging
import os
import re
import sqlite3
import uuid
from http import HTTPStatus
from fastapi import Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger('security.errors')

REQUEST_ID_HEADER = 'X-Request-ID'
_SAFE_REQUEST_ID = re.compile(r'^[A-Za-z0-9._-]{1,64}$')

# SQLite reports a temporarily unavailable database through OperationalError. Only these
# messages mean "try again later"; every other OperationalError is a programming error (500).
TRANSIENT_DATABASE_ERRORS = ('database is locked', 'database table is locked', 'unable to open database file',
                             'disk i/o error', 'database is busy')
DATABASE_RETRY_AFTER = 5


class ServiceUnavailable(Exception):
    """A required dependency cannot serve the request right now (HTTP 503)."""

    def __init__(self, message, retry_after=30, dependency=None):
        super().__init__(message)
        self.message = message
        self.retry_after = int(retry_after)
        self.dependency = dependency


def request_id(request: Request):
    return getattr(request.state, 'request_id', None) or '-'


def error_response(request: Request, status: int, message: str, headers=None, **extra):
    body = {'status': 'error', 'code': status, 'error': HTTPStatus(status).phrase, 'message': message,
            'path': request.url.path, 'request_id': request_id(request)} | extra
    merged = {REQUEST_ID_HEADER: request_id(request)} | dict(headers or {})
    return JSONResponse(status_code=status, content=body, headers=merged)


def is_transient_database_error(error: sqlite3.OperationalError):
    text = str(error).lower()
    return any(marker in text for marker in TRANSIENT_DATABASE_ERRORS)


def _field(location):
    # Drop FastAPI's leading 'body'/'query'/'path' marker only when a field name follows it.
    parts = [str(part) for part in location]
    return '.'.join(parts[1:] if len(parts) > 1 else parts)


def install_error_handlers(app, prefix):
    """Attach the Sprint II error policy and request-id tracing to one service application."""

    @app.middleware('http')
    async def assign_request_id(request: Request, call_next):
        supplied = request.headers.get(REQUEST_ID_HEADER, '')
        request.state.request_id = supplied if _SAFE_REQUEST_ID.fullmatch(supplied) else uuid.uuid4().hex
        response = await call_next(request)
        response.headers[REQUEST_ID_HEADER] = request.state.request_id
        return response

    # Registered for FastAPI's HTTPException as well: create_app() installs a handler for that
    # subclass, and Starlette picks the most specific class first.
    @app.exception_handler(HTTPException)
    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        message = exc.detail
        if exc.status_code == 404 and message == 'Not Found':
            message = 'The requested resource does not exist'
        elif exc.status_code == 405:
            message = f'Method {request.method} is not allowed for this resource'
        return error_response(request, exc.status_code, message, headers=getattr(exc, 'headers', None))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        problems = exc.errors()
        if any(problem.get('type') == 'json_invalid' for problem in problems):
            return error_response(request, 400, 'Malformed JSON request body')
        errors = [{'field': _field(problem['loc']), 'message': problem['msg']} for problem in problems]
        return error_response(request, 400, 'Invalid request', errors=errors)

    @app.exception_handler(sqlite3.IntegrityError)
    async def conflict(request: Request, exc: sqlite3.IntegrityError):
        return error_response(request, 409, 'Database constraint conflict: the record duplicates or contradicts '
                                            'existing data')

    @app.exception_handler(ServiceUnavailable)
    async def unavailable(request: Request, exc: ServiceUnavailable):
        extra = {'dependency': exc.dependency} if exc.dependency else {}
        return error_response(request, 503, exc.message, headers={'Retry-After': str(exc.retry_after)}, **extra)

    @app.exception_handler(sqlite3.OperationalError)
    async def database_error(request: Request, exc: sqlite3.OperationalError):
        if is_transient_database_error(exc):
            logger.warning('request_id=%s database unavailable: %s', request_id(request), exc)
            return error_response(request, 503, 'The security database is temporarily unavailable; retry shortly',
                                  headers={'Retry-After': str(DATABASE_RETRY_AFTER)}, dependency='database')
        return unexpected(request, exc)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        return unexpected(request, exc)

    def unexpected(request, exc):
        # Full diagnostic detail stays in the server log, correlated by request id.
        logger.error('request_id=%s unhandled %s on %s %s', request_id(request), type(exc).__name__,
                     request.method, request.url.path, exc_info=exc)
        return error_response(request, 500, 'An unexpected error occurred. Quote the request_id when reporting it.')

    if os.getenv('ENABLE_FAULT_INJECTION', '').lower() in ('1', 'true', 'yes'):
        # Opt-in, administrator-only route used to demonstrate the 500 handler. It is not
        # registered at all unless the deployment explicitly enables fault injection.
        from .auth import allowed

        @app.get(prefix + '/diagnostics/fault', tags=['Operations'], summary='Raise a controlled internal error',
                 include_in_schema=False)
        def injected_fault(user=Depends(allowed('admin'))):
            raise RuntimeError('Injected fault: connection string sqlite:////data/security.sqlite3 '
                               'and stack details must never reach the client')

    return app
