import json

import httpx

import checkin
from utils.browser import extract_auth_bundle, extract_bearer_token
from utils.config import AccountConfig, AppConfig
from utils.cookiecloud import find_auth_cookies


def _install_mock_httpx(monkeypatch, handler):
	client_class = httpx.Client

	def make_client(**kwargs):
		kwargs.pop('http2', None)
		return client_class(**kwargs, transport=httpx.MockTransport(handler))

	monkeypatch.setattr(checkin.httpx, 'Client', make_client)


def test_login_with_api_success_matches_anyrouter_v1_contract(monkeypatch):
	captured_requests = []

	def handler(request: httpx.Request) -> httpx.Response:
		captured_requests.append(request)
		assert request.method == 'POST'
		assert str(request.url) == 'https://anyrouter.top/api/user/login?turnstile='
		assert request.headers['referer'] == 'https://anyrouter.top/sign-in'
		assert request.headers['origin'] == 'https://anyrouter.top'
		assert json.loads(request.content.decode('utf-8')) == {
			'username': 'linuxdo_197608',
			'password': 'secret-password',
		}
		cookie_header = request.headers.get('cookie', '')
		assert 'acw_tc=tc1' in cookie_header
		assert 'cdn_sec_tc=cdn1' in cookie_header
		assert 'acw_sc__v2=sc1' in cookie_header

		return httpx.Response(
			200,
			json={
				'success': True,
				'message': '',
				'data': {
					'access_token': 'eyJ.access.jwt',
					'token_type': 'Bearer',
					'access_expires_at': 1796099123,
					'session': {'sid': 'sid-1234'},
					'user': {'id': 197608, 'username': 'linuxdo_197608'},
				},
			},
			headers=[
				('set-cookie', 'new_api_refresh=refresh-secret; Path=/api/user/auth; HttpOnly; SameSite=Strict'),
				('set-cookie', 'new_api_has_session=1; Path=/'),
			],
		)

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['anyrouter']

	result, should_fallback = checkin.login_with_api(
		'Test Account',
		provider,
		{'acw_tc': 'tc1', 'cdn_sec_tc': 'cdn1', 'acw_sc__v2': 'sc1'},
		'linuxdo_197608',
		'secret-password',
	)

	assert should_fallback is False
	assert result is not None
	assert result.access_token == 'eyJ.access.jwt'
	assert result.session_sid == 'sid-1234'
	assert result.api_user == '197608'
	assert result.should_logout is True
	assert result.cookies['new_api_refresh'] == 'refresh-secret'
	assert result.cookies['new_api_has_session'] == '1'
	assert result.cookies['acw_sc__v2'] == 'sc1'
	assert len(captured_requests) == 1


def test_login_with_api_rejects_bad_credentials_without_browser_fallback(monkeypatch):
	def handler(request: httpx.Request) -> httpx.Response:
		return httpx.Response(
			200,
			json={'success': False, 'message': 'Username or password is incorrect, or user has been banned'},
		)

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['anyrouter']

	result, should_fallback = checkin.login_with_api(
		'Test Account',
		provider,
		{'acw_tc': 'tc1'},
		'linuxdo_197608',
		'wrong-password',
	)

	assert result is None
	assert should_fallback is False


def test_login_with_api_falls_back_to_browser_on_challenge_or_non_json(monkeypatch):
	def handler(request: httpx.Request) -> httpx.Response:
		return httpx.Response(200, json={'success': True, 'data': {'flow_token': '2fa-flow'}})

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['anyrouter']

	result, should_fallback = checkin.login_with_api(
		'Test Account',
		provider,
		{'acw_tc': 'tc1'},
		'linuxdo_197608',
		'secret',
	)

	assert result is None
	assert should_fallback is True


def test_run_check_in_requests_bearer_flow_and_logout(monkeypatch):
	calls = []
	self_calls = 0

	def handler(request: httpx.Request) -> httpx.Response:
		nonlocal self_calls
		calls.append((request.method, request.url.path, dict(request.headers)))
		if request.method == 'GET' and request.url.path == '/api/user/self':
			self_calls += 1
			assert request.headers['authorization'] == 'Bearer eyJ.access.jwt'
			assert 'new-api-user' not in request.headers
			assert 'new_api_refresh=' not in request.headers.get('cookie', '')
			quota = 91281088 if self_calls == 1 else 91281088 + 12500000
			return httpx.Response(
				200,
				json={
					'success': True,
					'message': '',
					'data': {
						'id': 197608,
						'username': 'linuxdo_197608',
						'quota': quota,
						'used_quota': 636666752,
					},
				},
			)
		if request.method == 'POST' and request.url.path == '/api/user/checkin':
			assert request.headers['authorization'] == 'Bearer eyJ.access.jwt'
			return httpx.Response(
				200,
				json={
					'success': True,
					'message': 'Check-in successful',
					'data': {'quota_awarded': 12500000, 'checkin_date': '2026-12-01'},
				},
			)
		if request.method == 'POST' and request.url.path == '/api/user/auth/logout':
			assert request.headers['authorization'] == 'Bearer eyJ.access.jwt'
			assert request.headers['x-auth-session'] == 'sid-1234'
			assert 'new_api_refresh=refresh-secret' in request.headers.get('cookie', '')
			return httpx.Response(200, json={'success': True, 'message': ''})
		raise AssertionError(f'Unexpected request: {request.method} {request.url}')

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['anyrouter']
	account = AccountConfig(username='linuxdo_197608', password='secret')

	success, before, after = checkin.run_check_in_requests(
		{'acw_tc': 'tc1', 'new_api_refresh': 'refresh-secret'},
		account,
		'Main',
		provider,
		api_user_override='197608',
		access_token='eyJ.access.jwt',
		session_sid='sid-1234',
		should_logout=True,
	)

	assert success is True
	assert before is not None and before['quota'] == 182.56 and before['used_quota'] == 1273.33
	assert after is not None and after['quota'] == 207.56
	assert [c[:2] for c in calls] == [
		('GET', '/api/user/self'),
		('POST', '/api/user/checkin'),
		('GET', '/api/user/self'),
		('POST', '/api/user/auth/logout'),
	]


def test_run_check_in_requests_refreshes_token_from_new_api_refresh_cookie(monkeypatch):
	calls = []

	def handler(request: httpx.Request) -> httpx.Response:
		calls.append((request.method, request.url.path, request.headers.get('cookie', '')))
		if request.method == 'POST' and request.url.path == '/api/user/auth/refresh':
			assert 'new_api_refresh=cookie-refresh' in request.headers.get('cookie', '')
			assert request.headers['origin'] == 'https://anyrouter.top'
			return httpx.Response(
				200,
				json={
					'success': True,
					'data': {
						'access_token': 'refreshed-jwt',
						'token_type': 'Bearer',
						'session': {'sid': 'sid-refresh'},
						'user': {'id': 197608},
					},
				},
			)
		if request.method == 'GET' and request.url.path == '/api/user/self':
			assert request.headers['authorization'] == 'Bearer refreshed-jwt'
			assert 'new_api_refresh=' not in request.headers.get('cookie', '')
			return httpx.Response(
				200,
				json={'success': True, 'data': {'id': 197608, 'quota': 500000, 'used_quota': 0}},
			)
		if request.method == 'POST' and request.url.path == '/api/user/checkin':
			assert request.headers['authorization'] == 'Bearer refreshed-jwt'
			return httpx.Response(
				200,
				json={'success': False, 'message': '今天已经签过了', 'message_key': 'Already checked in today'},
			)
		raise AssertionError(f'Unexpected request: {request.method} {request.url}')

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['anyrouter']
	account = AccountConfig(cookies={'new_api_refresh': 'cookie-refresh'}, api_user='197608')

	success, before, after = checkin.run_check_in_requests(
		{'acw_tc': 'tc1', 'new_api_refresh': 'cookie-refresh'},
		account,
		'CookieCloud Account',
		provider,
	)

	assert success is True
	assert before is not None and before['quota'] == 1.0
	assert after is not None and after['quota'] == 1.0
	assert [c[:2] for c in calls] == [
		('POST', '/api/user/auth/refresh'),
		('GET', '/api/user/self'),
		('POST', '/api/user/checkin'),
		('GET', '/api/user/self'),
	]


def test_run_check_in_requests_keeps_legacy_session_auth_for_agentrouter(monkeypatch):
	def handler(request: httpx.Request) -> httpx.Response:
		assert request.method == 'GET'
		assert request.url.path == '/api/user/self'
		assert request.headers['new-api-user'] == '456'
		assert 'authorization' not in request.headers
		assert 'session=legacy-session' in request.headers.get('cookie', '')
		return httpx.Response(
			200,
			json={'success': True, 'data': {'id': 456, 'quota': 1000000, 'used_quota': 500000}},
		)

	_install_mock_httpx(monkeypatch, handler)
	provider = AppConfig.load_from_env().providers['agentrouter']
	account = AccountConfig(provider='agentrouter', cookies={'session': 'legacy-session'}, api_user='456')

	success, before, after = checkin.run_check_in_requests(
		{'acw_tc': 'tc1', 'session': 'legacy-session'},
		account,
		'Agent',
		provider,
	)

	assert success is True
	assert before is not None and before['quota'] == 2.0
	assert after is not None and after['used_quota'] == 1.0


def test_find_auth_cookies_prefers_new_api_refresh_for_bearer_provider():
	cookie_data = {
		'anyrouter.top': [
			{'domain': 'anyrouter.top', 'name': 'session', 'value': 'stale-legacy', 'path': '/'},
			{
				'domain': 'anyrouter.top',
				'name': 'new_api_refresh',
				'value': 'fresh-refresh-token',
				'path': '/api/user/auth',
			},
		]
	}

	assert find_auth_cookies(cookie_data, 'anyrouter.top', prefer_refresh=True) == {
		'new_api_refresh': 'fresh-refresh-token'
	}
	assert find_auth_cookies(cookie_data, 'anyrouter.top', prefer_refresh=False) == {'session': 'stale-legacy'}


def test_extract_auth_bundle_and_bearer_token():
	token, sid, user = extract_auth_bundle(
		{
			'success': True,
			'data': {
				'access_token': 'jwt-123',
				'session': {'sid': 'sid-abc'},
				'user': {'id': 197608},
			},
		}
	)
	assert token == 'jwt-123'
	assert sid == 'sid-abc'
	assert user == {'id': 197608}
	assert extract_bearer_token({'Authorization': 'Bearer jwt-123'}) == 'jwt-123'
	assert extract_bearer_token({'authorization': 'bearer jwt-456'}) == 'jwt-456'
	assert extract_bearer_token({'Authorization': 'Basic abc'}) is None
