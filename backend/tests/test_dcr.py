import sys
import time

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import jwt
import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


# Add the backend directory to sys.path so that `import validators`
# inside app.py resolves correctly when running tests from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.app import (
    _redact_client_secret,
    _redact_token,
    dcr_sessions,
    handle_dcr_register,
    handle_dcr_set_oauth2_config,
    handle_oauth2_exchange_code,
    handle_oauth2_get_auth_url,
    json_payload_for_log,
    sio,
)


# ==============================================================================
# Fixtures
# ==============================================================================


@pytest.fixture(autouse=True)
def clean_dcr_sessions():
    """Clear DCR sessions before and after each test."""
    dcr_sessions.clear()
    yield
    dcr_sessions.clear()


@pytest.fixture
def mock_sio_emit():
    """Mock the Socket.IO emit method."""
    with patch.object(sio, 'emit', new_callable=AsyncMock) as mock_emit:
        yield mock_emit


@pytest.fixture
def sa_key():
    """Fixture providing a test service account key with a real RSA key."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return {
        'private_key': pem.decode('utf-8'),
        'client_email': 'test@test-project.iam.gserviceaccount.com',
    }


# ==============================================================================
# Tests for helper functions
# ==============================================================================


class TestHelperFunctions:
    def test_json_payload_for_log(self):
        payload = {'iss': 'test', 'sub': 'user1', 'exp': 123}
        result = json_payload_for_log(payload)
        assert result == payload
        assert result is not payload

    def test_redact_client_secret(self):
        data = {'client_id': 'id123', 'client_secret': 'supersecret'}
        result = _redact_client_secret(data)
        assert result['client_id'] == 'id123'
        assert result['client_secret'] == '***REDACTED***'
        assert data['client_secret'] == 'supersecret'

    def test_redact_client_secret_no_secret(self):
        data = {'client_id': 'id123'}
        result = _redact_client_secret(data)
        assert 'client_secret' not in result

    def test_redact_token_long(self):
        assert _redact_token('abcdefghijklmnop') == 'abcdefgh...'

    def test_redact_token_short(self):
        assert _redact_token('abc') == '***'

    def test_redact_token_empty(self):
        assert _redact_token('') == '***'


# ==============================================================================
# Tests for dcr_set_oauth2_config
# ==============================================================================


class TestDcrSetOAuth2Config:
    @pytest.mark.asyncio
    async def test_stores_config(self):
        sid = 'test-sid-1'
        data = {
            'authorizationUrl': 'https://idp.example.com/authorize',
            'tokenUrl': 'https://idp.example.com/token',
            'scopes': {'openid': 'OpenID'},
        }
        await handle_dcr_set_oauth2_config(sid, data)

        assert sid in dcr_sessions
        config = dcr_sessions[sid]['oauth2_config']
        assert (
            config['authorization_url'] == 'https://idp.example.com/authorize'
        )
        assert config['token_url'] == 'https://idp.example.com/token'
        assert config['scopes'] == {'openid': 'OpenID'}

    @pytest.mark.asyncio
    async def test_updates_existing_session(self):
        sid = 'test-sid-2'
        dcr_sessions[sid] = {'client_id': 'existing'}
        data = {
            'authorizationUrl': 'https://idp.example.com/authorize',
            'tokenUrl': 'https://idp.example.com/token',
        }
        await handle_dcr_set_oauth2_config(sid, data)

        assert dcr_sessions[sid]['client_id'] == 'existing'
        assert 'oauth2_config' in dcr_sessions[sid]


# ==============================================================================
# Tests for dcr_register
# ==============================================================================


class TestDcrRegister:
    @pytest.mark.asyncio
    async def test_sa_key_mode_success(self, mock_sio_emit, sa_key):
        sid = 'test-sid-sa'
        dcr_response = {
            'client_id': 'new-client-id',
            'client_secret': 'new-client-secret',
            'client_secret_expires_at': 0,
        }

        mock_response = MagicMock()
        mock_response.json.return_value = dcr_response
        mock_response.status_code = 200

        with patch('backend.app.httpx.AsyncClient') as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.return_value = mock_response
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=False)
            mock_client_class.return_value = mock_client

            await handle_dcr_register(
                sid,
                {
                    'mode': 'sa_key',
                    'serviceAccountKey': sa_key,
                    'audience': 'https://mycompany.com',
                    'subject': 'proc-123',
                    'orderId': 'order-456',
                    'redirectUri': 'http://localhost:5001/oauth2/callback',
                    'targetUrl': 'https://agent.example.com/dcr',
                },
            )

        assert dcr_sessions[sid]['client_id'] == 'new-client-id'
        assert dcr_sessions[sid]['client_secret'] == 'new-client-secret'
        assert (
            dcr_sessions[sid]['redirect_uri']
            == 'http://localhost:5001/oauth2/callback'
        )

        # Verify the POST was made with a software_statement
        mock_client.post.assert_called_once()
        call_args = mock_client.post.call_args
        assert call_args[0][0] == 'https://agent.example.com/dcr'
        assert 'software_statement' in call_args[1]['json']

        # Verify the JWT payload
        posted_jwt = call_args[1]['json']['software_statement']
        decoded = jwt.decode(posted_jwt, options={'verify_signature': False})
        assert decoded['sub'] == 'proc-123'
        assert decoded['aud'] == 'https://mycompany.com'
        assert decoded['google.order'] == 'order-456'
        assert decoded['auth_app_redirect_uris'] == [
            'http://localhost:5001/oauth2/callback'
        ]

        # Verify dcr_registered emitted with success
        registered_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'dcr_registered'
        ]
        assert len(registered_calls) == 1
        assert registered_calls[0][0][1]['status'] == 'success'
        assert registered_calls[0][0][1]['clientId'] == 'new-client-id'

    @pytest.mark.asyncio
    async def test_presigned_jwt_mode_success(self, mock_sio_emit):
        sid = 'test-sid-jwt'
        dcr_response = {
            'client_id': 'jwt-client-id',
            'client_secret': 'jwt-client-secret',
        }

        mock_response = MagicMock()
        mock_response.json.return_value = dcr_response
        mock_response.status_code = 200

        with patch('backend.app.httpx.AsyncClient') as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.return_value = mock_response
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=False)
            mock_client_class.return_value = mock_client

            await handle_dcr_register(
                sid,
                {
                    'mode': 'presigned_jwt',
                    'softwareStatement': 'eyJ0eXAi.eyJzdWIi.signature',
                    'targetUrl': 'https://agent.example.com/dcr',
                    'redirectUri': 'http://localhost:5001/oauth2/callback',
                },
            )

        assert dcr_sessions[sid]['client_id'] == 'jwt-client-id'

        call_args = mock_client.post.call_args
        assert (
            call_args[1]['json']['software_statement']
            == 'eyJ0eXAi.eyJzdWIi.signature'
        )

    @pytest.mark.asyncio
    async def test_manual_mode_success(self, mock_sio_emit):
        sid = 'test-sid-manual'
        await handle_dcr_register(
            sid,
            {
                'mode': 'manual',
                'clientId': 'manual-client-id',
                'clientSecret': 'manual-client-secret',
                'redirectUri': 'http://localhost:5001/oauth2/callback',
            },
        )

        assert dcr_sessions[sid]['client_id'] == 'manual-client-id'
        assert dcr_sessions[sid]['client_secret'] == 'manual-client-secret'

        mock_sio_emit.assert_called_with(
            'dcr_registered',
            {'status': 'success', 'clientId': 'manual-client-id'},
            to=sid,
        )

    @pytest.mark.asyncio
    async def test_unknown_mode(self, mock_sio_emit):
        sid = 'test-sid-unknown'
        await handle_dcr_register(sid, {'mode': 'invalid_mode'})

        mock_sio_emit.assert_called_with(
            'dcr_registered',
            {'status': 'error', 'message': 'Unknown mode: invalid_mode'},
            to=sid,
        )

    @pytest.mark.asyncio
    async def test_sa_key_http_error(self, mock_sio_emit, sa_key):
        sid = 'test-sid-err'

        with patch('backend.app.httpx.AsyncClient') as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.side_effect = httpx.ConnectError(
                'Connection refused'
            )
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=False)
            mock_client_class.return_value = mock_client

            await handle_dcr_register(
                sid,
                {
                    'mode': 'sa_key',
                    'serviceAccountKey': sa_key,
                    'audience': 'https://mycompany.com',
                    'subject': 'proc-123',
                    'orderId': 'order-456',
                    'redirectUri': 'http://localhost/callback',
                    'targetUrl': 'https://unreachable.example.com/dcr',
                },
            )

        error_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'dcr_registered'
        ]
        assert len(error_calls) == 1
        assert error_calls[0][0][1]['status'] == 'error'


# ==============================================================================
# Tests for oauth2_get_auth_url
# ==============================================================================


class TestOAuth2GetAuthUrl:
    @pytest.mark.asyncio
    async def test_generates_auth_url(self, mock_sio_emit):
        sid = 'test-sid-auth'
        dcr_sessions[sid] = {
            'client_id': 'my-client-id',
            'oauth2_config': {
                'authorization_url': 'https://idp.example.com/authorize',
                'token_url': 'https://idp.example.com/token',
                'scopes': {'openid': 'OpenID', 'agent:time': 'Agent Time'},
            },
        }

        await handle_oauth2_get_auth_url(
            sid,
            {'redirectUri': 'http://localhost:5001/oauth2/callback'},
        )

        assert 'code_verifier' in dcr_sessions[sid]
        assert 'state' in dcr_sessions[sid]
        assert len(dcr_sessions[sid]['code_verifier']) >= 32
        assert len(dcr_sessions[sid]['state']) >= 16

        auth_url_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'oauth2_auth_url'
        ]
        assert len(auth_url_calls) == 1
        auth_data = auth_url_calls[0][0][1]
        assert 'authUrl' in auth_data
        assert 'state' in auth_data

        auth_url = auth_data['authUrl']
        assert 'response_type=code' in auth_url
        assert 'client_id=my-client-id' in auth_url
        assert 'code_challenge_method=S256' in auth_url
        assert 'code_challenge=' in auth_url

    @pytest.mark.asyncio
    async def test_no_session_error(self, mock_sio_emit):
        await handle_oauth2_get_auth_url('nonexistent-sid', {})

        mock_sio_emit.assert_called_with(
            'oauth2_auth_url',
            {'status': 'error', 'message': 'No DCR session found.'},
            to='nonexistent-sid',
        )

    @pytest.mark.asyncio
    async def test_no_client_id_error(self, mock_sio_emit):
        dcr_sessions['sid-no-client'] = {'oauth2_config': {}}

        await handle_oauth2_get_auth_url('sid-no-client', {})

        error_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'oauth2_auth_url'
        ]
        assert error_calls[0][0][1]['status'] == 'error'


# ==============================================================================
# Tests for oauth2_exchange_code
# ==============================================================================


class TestOAuth2ExchangeCode:
    @pytest.mark.asyncio
    async def test_success(self, mock_sio_emit):
        sid = 'test-sid-exchange'
        dcr_sessions[sid] = {
            'client_id': 'my-client-id',
            'client_secret': 'my-client-secret',
            'code_verifier': 'test-verifier',
            'state': 'test-state-123',
            'redirect_uri': 'http://localhost:5001/oauth2/callback',
            'oauth2_config': {
                'token_url': 'https://idp.example.com/token',
            },
        }

        token_response = {
            'access_token': 'at-1234567890abcdef',
            'refresh_token': 'rt-abcdef',
            'expires_in': 3600,
            'token_type': 'Bearer',
        }

        mock_response = MagicMock()
        mock_response.json.return_value = token_response
        mock_response.status_code = 200

        with patch('backend.app.httpx.AsyncClient') as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.return_value = mock_response
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=False)
            mock_client_class.return_value = mock_client

            await handle_oauth2_exchange_code(
                sid,
                {
                    'code': 'auth-code-xyz',
                    'state': 'test-state-123',
                },
            )

        assert dcr_sessions[sid]['access_token'] == 'at-1234567890abcdef'
        assert dcr_sessions[sid]['refresh_token'] == 'rt-abcdef'
        assert dcr_sessions[sid]['token_expires_at'] > time.time()

        call_args = mock_client.post.call_args
        assert call_args[0][0] == 'https://idp.example.com/token'
        form_data = call_args[1]['data']
        assert form_data['grant_type'] == 'authorization_code'
        assert form_data['code'] == 'auth-code-xyz'
        assert form_data['code_verifier'] == 'test-verifier'

        token_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'oauth2_token_received'
        ]
        assert len(token_calls) == 1
        assert token_calls[0][0][1]['status'] == 'success'
        assert token_calls[0][0][1]['expiresIn'] == 3600

    @pytest.mark.asyncio
    async def test_state_mismatch(self, mock_sio_emit):
        sid = 'test-sid-mismatch'
        dcr_sessions[sid] = {'state': 'correct-state'}

        await handle_oauth2_exchange_code(
            sid,
            {'code': 'some-code', 'state': 'wrong-state'},
        )

        mock_sio_emit.assert_called_with(
            'oauth2_token_received',
            {'status': 'error', 'message': 'State parameter mismatch.'},
            to=sid,
        )

    @pytest.mark.asyncio
    async def test_no_session(self, mock_sio_emit):
        await handle_oauth2_exchange_code(
            'nonexistent-sid',
            {'code': 'code', 'state': 'state'},
        )

        mock_sio_emit.assert_called_with(
            'oauth2_token_received',
            {'status': 'error', 'message': 'No DCR session found.'},
            to='nonexistent-sid',
        )

    @pytest.mark.asyncio
    async def test_http_error(self, mock_sio_emit):
        sid = 'test-sid-token-err'
        dcr_sessions[sid] = {
            'client_id': 'id',
            'client_secret': 'secret',
            'code_verifier': 'verifier',
            'state': 'state-1',
            'redirect_uri': 'http://localhost/callback',
            'oauth2_config': {
                'token_url': 'https://idp.example.com/token',
            },
        }

        with patch('backend.app.httpx.AsyncClient') as mock_client_class:
            mock_client = AsyncMock()
            mock_client.post.side_effect = httpx.ConnectError('Timeout')
            mock_client.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client.__aexit__ = AsyncMock(return_value=False)
            mock_client_class.return_value = mock_client

            await handle_oauth2_exchange_code(
                sid,
                {'code': 'code', 'state': 'state-1'},
            )

        error_calls = [
            c
            for c in mock_sio_emit.call_args_list
            if c[0][0] == 'oauth2_token_received'
        ]
        assert len(error_calls) == 1
        assert error_calls[0][0][1]['status'] == 'error'
