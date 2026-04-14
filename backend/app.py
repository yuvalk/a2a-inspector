import base64
import hashlib
import logging
import secrets
import time

from pathlib import Path
from typing import Any
from urllib.parse import quote_plus, urlencode, urlparse, urlunparse
from uuid import uuid4

import bleach
import httpx
import jwt
import socketio
import validators

from a2a.client import A2ACardResolver
from a2a.client.client import Client, ClientConfig, ClientEvent
from a2a.client.client_factory import ClientFactory
from a2a.types import (
    AgentCard,
    FilePart,
    FileWithBytes,
    Message,
    Role,
    Task,
    TaskArtifactUpdateEvent,
    TaskStatusUpdateEvent,
    TextPart,
    TransportProtocol,
)
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates


STANDARD_HEADERS = {
    'host',
    'user-agent',
    'accept',
    'content-type',
    'content-length',
    'connection',
    'accept-encoding',
}

# ==============================================================================
# Setup
# ==============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
)
logger = logging.getLogger(__name__)

_BACKEND_DIR = Path(__file__).resolve().parent
_FRONTEND_PUBLIC_DIR = str(_BACKEND_DIR.parent / 'frontend' / 'public')

app = FastAPI()
# NOTE: In a production environment, cors_allowed_origins should be restricted
# to the specific frontend domain, not a wildcard '*'.
sio = socketio.AsyncServer(async_mode='asgi', cors_allowed_origins='*')
socket_app = socketio.ASGIApp(sio)

templates = Jinja2Templates(directory=_FRONTEND_PUBLIC_DIR)

# ==============================================================================
# State Management
# ==============================================================================

# NOTE: This global dictionary stores state. For a simple inspector tool with
# transient connections, this is acceptable. For a scalable production service,
# a more robust state management solution (e.g., Redis) would be required.
clients: dict[str, tuple[httpx.AsyncClient, Client, AgentCard, str]] = {}
dcr_sessions: dict[str, dict[str, Any]] = {}


# ==============================================================================
# Socket.IO Event Helpers
# ==============================================================================


async def _emit_debug_log(
    sid: str, event_id: str, log_type: str, data: Any
) -> None:
    """Helper to emit a structured debug log event to the client."""
    await sio.emit(
        'debug_log', {'type': log_type, 'data': data, 'id': event_id}, to=sid
    )


async def _process_a2a_response(
    client_event: ClientEvent | Message,
    sid: str,
    request_id: str,
) -> None:
    """Processes a response from the A2A client, validates it, and emits events.

    This function handles the incoming ClientEvent or Message object,
    correlating it with the original request using the session ID and request ID.

    Args:
    client_event: The event or message received.
    sid: The session ID associated with the original request.
    request_id: The unique ID of the original request.
    """
    # The response payload 'event' (Task, Message, etc.) may have its own 'id',
    # which can differ from the JSON-RPC request/response 'id'. We prioritize
    # the payload's ID for client-side correlation if it exists.

    event: TaskStatusUpdateEvent | TaskArtifactUpdateEvent | Task | Message
    if isinstance(client_event, tuple):
        event = client_event[1] if client_event[1] else client_event[0]
    else:
        event = client_event

    response_id = getattr(event, 'id', request_id)

    response_data = event.model_dump(exclude_none=True)
    response_data['id'] = response_id

    validation_errors = validators.validate_message(response_data)
    response_data['validation_errors'] = validation_errors

    await _emit_debug_log(sid, response_id, 'response', response_data)
    await sio.emit('agent_response', response_data, to=sid)


def get_card_resolver(
    client: httpx.AsyncClient, agent_card_url: str
) -> A2ACardResolver:
    """Returns an A2ACardResolver for the given agent card URL."""
    parsed_url = urlparse(agent_card_url)
    base_url = f'{parsed_url.scheme}://{parsed_url.netloc}'
    path_with_query = urlunparse(
        ('', '', parsed_url.path, '', parsed_url.query, '')
    )
    card_path = path_with_query.lstrip('/')
    if card_path:
        card_resolver = A2ACardResolver(
            client, base_url, agent_card_path=card_path
        )
    else:
        card_resolver = A2ACardResolver(client, base_url)

    return card_resolver


# ==============================================================================
# FastAPI Routes
# ==============================================================================


@app.get('/', response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    """Serve the main index.html page."""
    return templates.TemplateResponse('index.html', {'request': request})


@app.post('/agent-card')
async def get_agent_card(request: Request) -> JSONResponse:
    """Fetch and validate the agent card from a given URL."""
    # 1. Parse request and get sid. If this fails, we can't do much.
    try:
        request_data = await request.json()
        agent_url = request_data.get('url')
        sid = request_data.get('sid')

        if not agent_url or not sid:
            return JSONResponse(
                content={'error': 'Agent URL and SID are required.'},
                status_code=400,
            )
    except Exception:
        logger.warning('Failed to parse JSON from /agent-card request.')
        return JSONResponse(
            content={'error': 'Invalid request body.'}, status_code=400
        )

    # Extract custom headers from the request
    custom_headers = {
        name: value
        for name, value in request.headers.items()
        if name.lower() not in STANDARD_HEADERS
    }

    # 2. Log the request.
    await _emit_debug_log(
        sid,
        'http-agent-card',
        'request',
        {
            'endpoint': '/agent-card',
            'payload': request_data,
            'custom_headers': custom_headers,
        },
    )

    # 3. Perform the main action and prepare response.
    try:
        async with httpx.AsyncClient(
            timeout=30.0, headers=custom_headers
        ) as client:
            card_resolver = get_card_resolver(client, agent_url)
            card = await card_resolver.get_agent_card()

        card_data = card.model_dump(exclude_none=True)
        validation_errors = validators.validate_agent_card(card_data)
        response_data = {
            'card': card_data,
            'validation_errors': validation_errors,
        }
        response_status = 200

    except httpx.RequestError as e:
        logger.error(
            f'Failed to connect to agent at {agent_url}', exc_info=True
        )
        response_data = {'error': f'Failed to connect to agent: {e}'}
        response_status = 502  # Bad Gateway
    except Exception as e:
        logger.error('An internal server error occurred', exc_info=True)
        response_data = {'error': f'An internal server error occurred: {e}'}
        response_status = 500

    # 4. Log the response and return it.
    await _emit_debug_log(
        sid,
        'http-agent-card',
        'response',
        {'status': response_status, 'payload': response_data},
    )
    return JSONResponse(content=response_data, status_code=response_status)


# ==============================================================================
# Socket.IO Event Handlers
# ==============================================================================


@sio.on('connect')
async def handle_connect(sid: str, environ: dict[str, Any]) -> None:
    """Handle the 'connect' socket.io event."""
    logger.info(f'Client connected: {sid}, environment: {environ}')


@sio.on('disconnect')
async def handle_disconnect(sid: str) -> None:
    """Handle the 'disconnect' socket.io event."""
    logger.info(f'Client disconnected: {sid}')
    if sid in clients:
        httpx_client, _, _, _ = clients.pop(sid)
        await httpx_client.aclose()
        logger.info(f'Cleaned up client for {sid}')
    dcr_sessions.pop(sid, None)


@sio.on('initialize_client')
async def handle_initialize_client(sid: str, data: dict[str, Any]) -> None:
    """Handle the 'initialize_client' socket.io event."""
    agent_card_url = data.get('url')

    custom_headers = data.get('customHeaders', {})

    # Inject DCR access token if available
    if sid in dcr_sessions and dcr_sessions[sid].get('access_token'):
        custom_headers['Authorization'] = (
            f'Bearer {dcr_sessions[sid]["access_token"]}'
        )

    if not agent_card_url:
        await sio.emit(
            'client_initialized',
            {'status': 'error', 'message': 'Agent URL is required.'},
            to=sid,
        )
        return

    httpx_client = None
    try:
        httpx_client = httpx.AsyncClient(timeout=600.0, headers=custom_headers)
        card_resolver = get_card_resolver(httpx_client, agent_card_url)
        card = await card_resolver.get_agent_card()

        a2a_config = ClientConfig(
            supported_transports=[
                TransportProtocol.jsonrpc,
                TransportProtocol.http_json,
                TransportProtocol.jsonrpc,
                TransportProtocol.grpc,
            ],
            use_client_preference=True,
            httpx_client=httpx_client,
        )
        factory = ClientFactory(a2a_config)
        a2a_client = factory.create(card)
        transport_protocol = (
            card.preferred_transport or TransportProtocol.jsonrpc
        )

        clients[sid] = (httpx_client, a2a_client, card, transport_protocol)

        input_modes = getattr(card, 'default_input_modes', ['text/plain'])
        output_modes = getattr(card, 'default_output_modes', ['text/plain'])

        await sio.emit(
            'client_initialized',
            {
                'status': 'success',
                'transport': str(transport_protocol),
                'inputModes': input_modes,
                'outputModes': output_modes,
            },
            to=sid,
        )
    except Exception as e:
        logger.error(
            f'Failed to initialize client for {sid}: {e}', exc_info=True
        )
        # Clean up httpx_client
        if httpx_client is not None:
            await httpx_client.aclose()
        await sio.emit(
            'client_initialized', {'status': 'error', 'message': str(e)}, to=sid
        )


@sio.on('send_message')
async def handle_send_message(sid: str, json_data: dict[str, Any]) -> None:
    """Handle the 'send_message' socket.io event."""
    message_text = bleach.clean(json_data.get('message', ''))

    message_id = json_data.get('id', str(uuid4()))
    context_id = json_data.get('contextId')
    metadata = json_data.get('metadata', {})

    if sid not in clients:
        await sio.emit(
            'agent_response',
            {'error': 'Client not initialized.', 'id': message_id},
            to=sid,
        )
        return

    _, a2a_client, _, transport = clients[sid]

    attachments = json_data.get('attachments', [])

    parts: list = []
    if message_text:
        parts.append(TextPart(text=str(message_text)))  # type: ignore[arg-type]

    for attachment in attachments:
        parts.append(
            FilePart(  # type: ignore[arg-type]
                file=FileWithBytes(
                    bytes=attachment['data'], mime_type=attachment['mimeType']
                )
            )
        )

    message = Message(
        role=Role.user,
        parts=parts,
        message_id=message_id,
        context_id=context_id,
        metadata=metadata,
    )

    debug_request = {
        'transport': transport,
        'method': 'message/send',
        'message': message.model_dump(exclude_none=True),
    }
    await _emit_debug_log(sid, message_id, 'request', debug_request)

    try:
        response_stream = a2a_client.send_message(message)
        async for stream_result in response_stream:
            await _process_a2a_response(stream_result, sid, message_id)

    except Exception as e:
        logger.error(f'Failed to send message for sid {sid}', exc_info=True)
        await sio.emit(
            'agent_response',
            {'error': f'Failed to send message: {e}', 'id': message_id},
            to=sid,
        )


# ==============================================================================
# DCR and OAuth2 Socket.IO Event Handlers
# ==============================================================================


@sio.on('dcr_set_oauth2_config')
async def handle_dcr_set_oauth2_config(sid: str, data: dict[str, Any]) -> None:
    """Handle the 'dcr_set_oauth2_config' socket.io event."""
    if sid not in dcr_sessions:
        dcr_sessions[sid] = {}
    dcr_sessions[sid]['oauth2_config'] = {
        'authorization_url': data.get('authorizationUrl'),
        'token_url': data.get('tokenUrl'),
        'scopes': data.get('scopes', {}),
    }


@sio.on('dcr_register')
async def handle_dcr_register(sid: str, data: dict[str, Any]) -> None:
    """Handle the 'dcr_register' socket.io event.

    Supports three modes:
    - sa_key: Sign a JWT from a service account key and POST to DCR endpoint
    - presigned_jwt: POST a pre-signed software statement to DCR endpoint
    - manual: Directly provide client_id and client_secret
    """
    mode = data.get('mode')
    event_id = f'dcr-register-{int(time.time())}'

    if sid not in dcr_sessions:
        dcr_sessions[sid] = {}

    try:
        if mode == 'sa_key':
            sa_key = data.get('serviceAccountKey', {})
            private_key = sa_key.get('private_key', '')
            client_email = sa_key.get('client_email', '')
            redirect_uri = data.get('redirectUri', '')
            target_url = data.get('targetUrl', '')

            now = int(time.time())
            jwt_payload = {
                'iss': f'https://www.googleapis.com/service_accounts/v1/metadata/x509/{quote_plus(client_email)}',
                'sub': data.get('subject', ''),
                'aud': data.get('audience', ''),
                'google.order': data.get('orderId', ''),
                'auth_app_redirect_uris': [redirect_uri],
                'iat': now,
                'exp': now + 3600,
            }

            software_statement = jwt.encode(
                jwt_payload, private_key, algorithm='RS256'
            )

            await _dcr_post_software_statement(
                sid,
                event_id,
                target_url,
                software_statement,
                {
                    'url': target_url,
                    'payload': json_payload_for_log(jwt_payload),
                },
            )
            dcr_sessions[sid]['redirect_uri'] = redirect_uri

        elif mode == 'presigned_jwt':
            software_statement = data.get('softwareStatement', '')
            target_url = data.get('targetUrl', '')

            await _dcr_post_software_statement(
                sid,
                event_id,
                target_url,
                software_statement,
                {
                    'url': target_url,
                    'payload': {'software_statement': '(presigned)'},
                },
            )

        elif mode == 'manual':
            dcr_sessions[sid]['client_id'] = data.get('clientId')
            dcr_sessions[sid]['client_secret'] = data.get('clientSecret')

            await sio.emit(
                'dcr_registered',
                {'status': 'success', 'clientId': data.get('clientId')},
                to=sid,
            )

        else:
            await sio.emit(
                'dcr_registered',
                {'status': 'error', 'message': f'Unknown mode: {mode}'},
                to=sid,
            )

    except (httpx.HTTPError, jwt.PyJWTError) as e:
        logger.error(f'DCR registration failed for {sid}: {e}', exc_info=True)
        await sio.emit(
            'dcr_registered',
            {'status': 'error', 'message': str(e)},
            to=sid,
        )
    except Exception as e:
        logger.error(f'DCR registration failed for {sid}: {e}', exc_info=True)
        await sio.emit(
            'dcr_registered',
            {'status': 'error', 'message': str(e)},
            to=sid,
        )


@sio.on('oauth2_get_auth_url')
async def handle_oauth2_get_auth_url(sid: str, data: dict[str, Any]) -> None:
    """Handle the 'oauth2_get_auth_url' socket.io event."""
    event_id = f'oauth2-auth-url-{int(time.time())}'

    if sid not in dcr_sessions:
        await sio.emit(
            'oauth2_auth_url',
            {'status': 'error', 'message': 'No DCR session found.'},
            to=sid,
        )
        return

    session = dcr_sessions[sid]
    if not session.get('client_id') or not session.get('oauth2_config'):
        await sio.emit(
            'oauth2_auth_url',
            {
                'status': 'error',
                'message': 'Client not registered or OAuth2 config missing.',
            },
            to=sid,
        )
        return

    oauth2_config = session['oauth2_config']

    # Generate PKCE code verifier and challenge
    code_verifier = secrets.token_urlsafe(32)
    code_challenge_digest = hashlib.sha256(
        code_verifier.encode('ascii')
    ).digest()
    code_challenge = (
        base64.urlsafe_b64encode(code_challenge_digest)
        .rstrip(b'=')
        .decode('ascii')
    )

    # Generate state parameter
    state = secrets.token_urlsafe(16)

    # Store PKCE and state in session
    session['code_verifier'] = code_verifier
    session['state'] = state

    # Determine redirect URI
    redirect_uri = data.get('redirectUri') or session.get('redirect_uri', '')
    session['redirect_uri'] = redirect_uri

    # Build scope string from config keys
    scopes = oauth2_config.get('scopes', {})
    scope_str = ' '.join(scopes.keys()) if scopes else ''

    # Build authorization URL
    params = {
        'response_type': 'code',
        'client_id': session['client_id'],
        'redirect_uri': redirect_uri,
        'scope': scope_str,
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
    }
    auth_url = f'{oauth2_config["authorization_url"]}?{urlencode(params)}'

    await _emit_debug_log(
        sid,
        event_id,
        'request',
        {'auth_url': auth_url},
    )

    await sio.emit(
        'oauth2_auth_url',
        {'authUrl': auth_url, 'state': state},
        to=sid,
    )


@sio.on('oauth2_exchange_code')
async def handle_oauth2_exchange_code(sid: str, data: dict[str, Any]) -> None:
    """Handle the 'oauth2_exchange_code' socket.io event."""
    event_id = f'oauth2-exchange-{int(time.time())}'

    if sid not in dcr_sessions:
        await sio.emit(
            'oauth2_token_received',
            {'status': 'error', 'message': 'No DCR session found.'},
            to=sid,
        )
        return

    session = dcr_sessions[sid]

    # Validate state parameter
    if data.get('state') != session.get('state'):
        await sio.emit(
            'oauth2_token_received',
            {'status': 'error', 'message': 'State parameter mismatch.'},
            to=sid,
        )
        return

    oauth2_config = session.get('oauth2_config', {})
    token_url = oauth2_config.get('token_url', '')

    form_data = {
        'grant_type': 'authorization_code',
        'code': data.get('code', ''),
        'redirect_uri': session.get('redirect_uri', ''),
        'client_id': session.get('client_id', ''),
        'client_secret': session.get('client_secret', ''),
        'code_verifier': session.get('code_verifier', ''),
    }

    await _emit_debug_log(
        sid,
        event_id,
        'request',
        {
            'url': token_url,
            'form_data': {
                k: v for k, v in form_data.items() if k != 'client_secret'
            },
        },
    )

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(token_url, data=form_data)
            token_data = response.json()

        access_token = token_data.get('access_token', '')
        refresh_token = token_data.get('refresh_token')
        expires_in = token_data.get('expires_in', 0)
        token_type = token_data.get('token_type', 'Bearer')

        session['access_token'] = access_token
        session['refresh_token'] = refresh_token
        session['token_expires_at'] = int(time.time()) + int(expires_in)

        # Log with partially redacted token
        redacted_token = _redact_token(access_token)

        await _emit_debug_log(
            sid,
            event_id,
            'response',
            {
                'status_code': response.status_code,
                'token_type': token_type,
                'expires_in': expires_in,
                'access_token': redacted_token,
            },
        )

        await sio.emit(
            'oauth2_token_received',
            {
                'status': 'success',
                'expiresIn': expires_in,
                'tokenType': token_type,
            },
            to=sid,
        )

    except httpx.HTTPError as e:
        logger.error(
            f'OAuth2 token exchange failed for {sid}: {e}', exc_info=True
        )
        await sio.emit(
            'oauth2_token_received',
            {'status': 'error', 'message': str(e)},
            to=sid,
        )
    except Exception as e:
        logger.error(
            f'OAuth2 token exchange failed for {sid}: {e}', exc_info=True
        )
        await sio.emit(
            'oauth2_token_received',
            {'status': 'error', 'message': str(e)},
            to=sid,
        )


# ==============================================================================
# DCR/OAuth2 Helper Functions
# ==============================================================================

_TOKEN_REDACT_PREFIX_LEN = 8


def json_payload_for_log(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the JWT payload suitable for debug logging.

    The signature is not included because this is called before signing.
    """
    return dict(payload)


def _redact_client_secret(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the response data with client_secret redacted."""
    redacted = dict(data)
    if 'client_secret' in redacted:
        redacted['client_secret'] = '***REDACTED***'
    return redacted


def _redact_token(token: str) -> str:
    """Return a partially redacted token for debug logging."""
    if len(token) > _TOKEN_REDACT_PREFIX_LEN:
        return token[:_TOKEN_REDACT_PREFIX_LEN] + '...'
    return '***'


async def _dcr_post_software_statement(
    sid: str,
    event_id: str,
    target_url: str,
    software_statement: str,
    log_payload: dict[str, Any],
) -> dict[str, Any]:
    """POST a software statement to a DCR endpoint and return the response.

    Handles debug logging for the request and response, stores client_id
    and client_secret in dcr_sessions, and emits dcr_registered.
    """
    await _emit_debug_log(sid, event_id, 'request', log_payload)

    async with httpx.AsyncClient(timeout=30.0) as client:
        response = await client.post(
            target_url,
            json={'software_statement': software_statement},
            headers={'Content-Type': 'application/json'},
        )
        response_data = response.json()

    dcr_sessions[sid]['client_id'] = response_data.get('client_id')
    dcr_sessions[sid]['client_secret'] = response_data.get('client_secret')

    await _emit_debug_log(
        sid,
        event_id,
        'response',
        {
            'status_code': response.status_code,
            'response': _redact_client_secret(response_data),
        },
    )

    await sio.emit(
        'dcr_registered',
        {'status': 'success', 'clientId': response_data.get('client_id')},
        to=sid,
    )

    return response_data


# ==============================================================================
# OAuth2 Callback Route
# ==============================================================================


@app.get('/oauth2/callback', response_class=HTMLResponse)
async def oauth2_callback(request: Request) -> HTMLResponse:
    """Serve the OAuth2 callback page.

    This page extracts the authorization code and state from the URL,
    sends them to the opener window via postMessage, and auto-closes.
    """
    html_content = """<!DOCTYPE html>
<html>
<head><title>OAuth2 Callback</title></head>
<body>
<p>Authorization complete. You can close this window.</p>
<script>
(function() {
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const state = params.get('state');
    if (window.opener) {
        window.opener.postMessage(
            {type: 'oauth2_callback', code: code, state: state},
            window.location.origin
        );
    }
    setTimeout(function() { window.close(); }, 2000);
})();
</script>
</body>
</html>"""
    return HTMLResponse(content=html_content)


# ==============================================================================
# Mount Socket.IO and Static Files
# ==============================================================================

# NOTE: These mounts must come after all @app route definitions, because
# FastAPI matches routes before mounts. If these were mounted earlier,
# routes like /oauth2/callback would be unreachable.
app.mount('/socket.io', socket_app)
app.mount('/static', StaticFiles(directory=_FRONTEND_PUBLIC_DIR), name='static')


# ==============================================================================
# Main Execution
# ==============================================================================


if __name__ == '__main__':
    import uvicorn

    # NOTE: The 'reload=True' flag is for development purposes only.
    # In a production environment, use a proper process manager like Gunicorn.
    uvicorn.run('app:app', host='127.0.0.1', port=5001, reload=True)
