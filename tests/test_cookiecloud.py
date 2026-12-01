import base64
import hashlib
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from dotenv import dotenv_values

from utils.config import AppConfig, load_accounts_config
from utils.cookiecloud import (
	CookieCloudError,
	decrypt_cookiecloud,
	fetch_cookiecloud,
	find_auth_cookies,
	find_session,
	sync_cookiecloud_accounts,
)

# Generated independently with Node's crypto AES-256-CBC and OpenSSL key derivation.
ENCRYPTED = (
	'U2FsdGVkX18xMjM0NTY3ONB+KWiZfvnN5wAPI/p5gdjsUTcg2usMVI91kplX1NGPdJX8WlZTC0OKqBxhNrzA'
	'xweU8TBPfVU1YU9Am1pxASXKRT+Tbq9vEwkQTkOm5AjkzbZKIr5xpNuIzDrjeAPLMgVn0ezJUnQ5hQwBMcVl'
	'lLegRgVwEyZJtxOgzXCcDvAx'
)


def encrypt_cookiecloud(uuid: str, password: str, data: dict, salt: bytes = b'12345678') -> str:
	"""Test helper mirroring CryptoJS passphrase encryption (verified against ENCRYPTED via decrypt)."""
	passphrase = hashlib.md5(f'{uuid}-{password}'.encode(), usedforsecurity=False).hexdigest()[:16].encode()
	key_iv = b''
	block = b''
	while len(key_iv) < 48:
		block = hashlib.md5(block + passphrase + salt, usedforsecurity=False).digest()
		key_iv += block
	padder = padding.PKCS7(128).padder()
	padded = padder.update(json.dumps(data, separators=(',', ':')).encode()) + padder.finalize()
	encryptor = Cipher(algorithms.AES(key_iv[:32]), modes.CBC(key_iv[32:48])).encryptor()
	return base64.b64encode(b'Salted__' + salt + encryptor.update(padded) + encryptor.finalize()).decode()


CLOUD_DATA = {
	'cookie_data': {
		'anyrouter.top': [
			{'domain': '.anyrouter.top', 'name': 'session', 'value': 'fixture-session', 'path': '/'},
			{
				'domain': 'anyrouter.top',
				'name': 'new_api_refresh',
				'value': 'fixture-refresh',
				'path': '/api/user/auth',
			},
		]
	}
}
CLOUD_ENCRYPTED = encrypt_cookiecloud('test-uuid', 'test-password', CLOUD_DATA)


@pytest.fixture(autouse=True)
def clear_cookiecloud_env(monkeypatch):
	for key in ('COOKIE_CLOUD_HOST', 'COOKIE_CLOUD_UUID', 'COOKIE_CLOUD_PASSWORD', 'ANYROUTER_ACCOUNTS', 'PROVIDERS'):
		monkeypatch.delenv(key, raising=False)


@pytest.fixture
def cloud_env(monkeypatch):
	monkeypatch.setenv('COOKIE_CLOUD_HOST', 'http://cookiecloud.test:8765/')
	monkeypatch.setenv('COOKIE_CLOUD_UUID', 'test-uuid')
	monkeypatch.setenv('COOKIE_CLOUD_PASSWORD', 'test-password')


@pytest.fixture
def mock_cloud(monkeypatch):
	client_class = httpx.AsyncClient
	requests = []

	def install(response=None, error=None):
		def handler(request):
			requests.append(request)
			if error:
				raise error
			return response or httpx.Response(200, json={'encrypted': CLOUD_ENCRYPTED})

		def make_client(**kwargs):
			assert kwargs['trust_env'] is False
			assert kwargs['timeout'] == 30
			return client_class(**kwargs, transport=httpx.MockTransport(handler))

		monkeypatch.setattr('utils.cookiecloud.httpx.AsyncClient', make_client)

	install()
	return install, requests


def test_decrypt_matches_independent_fixture():
	data = decrypt_cookiecloud('test-uuid', 'test-password', ENCRYPTED)
	assert data['cookie_data']['anyrouter.top'][0]['value'] == 'fixture-session'


def test_encrypt_helper_matches_independent_fixture():
	data = decrypt_cookiecloud('test-uuid', 'test-password', ENCRYPTED)
	assert encrypt_cookiecloud('test-uuid', 'test-password', data) == ENCRYPTED
	assert decrypt_cookiecloud('test-uuid', 'test-password', CLOUD_ENCRYPTED) == CLOUD_DATA


@pytest.mark.parametrize('encrypted', ['', 'not-base64', 'e30=', ENCRYPTED[:-4]])
def test_decrypt_rejects_invalid_data(encrypted):
	with pytest.raises(CookieCloudError, match='decryption failed'):
		decrypt_cookiecloud('test-uuid', 'test-password', encrypted)


def test_decrypt_wrong_password_does_not_disclose_secrets():
	with pytest.raises(CookieCloudError) as exc:
		decrypt_cookiecloud('private-uuid', 'private-password', ENCRYPTED)
	assert 'private-uuid' not in str(exc.value)
	assert 'private-password' not in str(exc.value)


async def test_fetch_uses_get_and_encoded_uuid(mock_cloud):
	_, requests = mock_cloud
	# The wrong UUID fails decryption after we verify URL encoding.
	with pytest.raises(CookieCloudError, match='decryption'):
		await fetch_cookiecloud('http://cookiecloud.test/base/', 'uuid/path?', 'test-password')
	assert requests[0].method == 'GET'
	assert requests[0].url.raw_path == b'/base/get/uuid%2Fpath%3F'
	assert not requests[0].content


@pytest.mark.parametrize(
	'response, message',
	[
		(httpx.Response(404, json={'error': 'not found'}), 'HTTP 404'),
		(httpx.Response(200, text='not json'), 'invalid JSON'),
		(httpx.Response(200, json={'cookie_data': {}}), 'missing encrypted'),
		(httpx.Response(200, json=[]), 'missing encrypted'),
	],
)
async def test_fetch_handles_bad_response(mock_cloud, response, message):
	install, _ = mock_cloud
	install(response=response)
	with pytest.raises(CookieCloudError, match=message):
		await fetch_cookiecloud('http://cookiecloud.test', 'test-uuid', 'test-password')


async def test_fetch_handles_timeout_without_disclosing_uuid(mock_cloud):
	install, _ = mock_cloud
	install(error=httpx.ConnectTimeout('http://cookiecloud.test/get/private-uuid'))
	with pytest.raises(CookieCloudError, match='Unable to reach') as exc:
		await fetch_cookiecloud('http://cookiecloud.test', 'private-uuid', 'test-password')
	assert 'private-uuid' not in str(exc.value)


def session(domain='.anyrouter.top', value='fresh', **extra):
	return {'domain': domain, 'name': 'session', 'value': value, 'path': '/', **extra}


def test_find_session_matches_cookie_domain_not_bucket():
	assert find_session({'other-bucket': [session()]}, 'anyrouter.top') == 'fresh'


@pytest.mark.parametrize(
	'cookie',
	[
		session(domain='evil-anyrouter.top'),
		session(domain='anyrouter.top.evil.test'),
		session(domain='app.anyrouter.top'),
		session(expirationDate=1),
		session(path='/console'),
		session(value=''),
		session(name='token'),
		{'name': 'session', 'domain': 123, 'value': 'wrong'},
	],
)
def test_find_session_rejects_inapplicable_cookies(cookie):
	with pytest.raises(CookieCloudError, match='No valid session'):
		find_session({'anyrouter.top': [cookie]}, 'anyrouter.top')


def test_find_session_parent_domain_and_host_only():
	assert find_session({'cookies': [session()]}, 'app.anyrouter.top') == 'fresh'
	with pytest.raises(CookieCloudError, match='No valid session'):
		find_session({'cookies': [session(hostOnly=True)]}, 'app.anyrouter.top')


def test_find_session_ignores_malformed_entries_and_deduplicates():
	cookies = {'bad': None, 'ok': [None, 'bad', session(), session(), session(expirationDate=1, value='stale')]}
	assert find_session(cookies, 'anyrouter.top') == 'fresh'


def test_find_session_rejects_distinct_values():
	with pytest.raises(CookieCloudError, match='Multiple sessions'):
		find_session({'cookies': [session(value='one'), session(value='two')]}, 'anyrouter.top')


def test_find_auth_cookies_bearer_requires_new_api_refresh():
	only_session = {'anyrouter.top': [session()]}
	with pytest.raises(CookieCloudError, match='No valid new_api_refresh for anyrouter.top'):
		find_auth_cookies(only_session, 'anyrouter.top', bearer=True)
	assert find_auth_cookies(only_session, 'anyrouter.top', bearer=False) == {'session': 'fresh'}


async def test_disabled_sync_does_not_change_environment(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', 'original')
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert (result.synced, result.targets, result.errors) == (0, 0, [])
	assert os.environ['ANYROUTER_ACCOUNTS'] == 'original'


def test_account_loader_rejects_non_boolean_cookiecloud(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"api_user":"123","cookies":{"session":"old"},"cookiecloud":"false"}]')
	assert load_accounts_config() is None


def test_account_loader_accepts_cookiecloud_only_account_without_api_user(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"name":"cloud","cookiecloud":true}]')
	accounts = load_accounts_config()
	assert accounts is not None and accounts[0].cookiecloud is True and accounts[0].api_user is None


async def test_partial_config_fails(monkeypatch):
	monkeypatch.setenv('COOKIE_CLOUD_HOST', 'http://cookiecloud.test')
	with pytest.raises(CookieCloudError, match='requires'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())


async def test_partial_config_non_strict_marks_targets(monkeypatch):
	monkeypatch.setenv('COOKIE_CLOUD_HOST', 'http://cookiecloud.test')
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"name":"main"}]')
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env(), strict=False)
	assert result.synced == 0 and 'requires' in result.errors[0]
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS']) == [{'name': 'main', 'cookiecloud': True}]


@pytest.mark.parametrize(
	'host',
	['cookiecloud.test', 'ftp://cookiecloud.test', 'http://cookiecloud.test/?key=x', 'http://[bad', 'http://host:bad'],
)
async def test_invalid_host_fails(cloud_env, monkeypatch, host):
	monkeypatch.setenv('COOKIE_CLOUD_HOST', host)
	with pytest.raises(CookieCloudError, match=r'HTTP\(S\)'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())


@pytest.mark.parametrize('accounts', ['', 'not-json', '{}', '[1]'])
async def test_invalid_accounts_fail(cloud_env, monkeypatch, accounts):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', accounts)
	with pytest.raises(CookieCloudError, match='JSON array'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())


@pytest.mark.parametrize(
	'account, message',
	[
		({'provider': 'agentrouter', 'cookiecloud': True}, 'requires api_user'),
		({'api_user': '123', 'cookiecloud': 'true'}, 'true or false'),
		({'api_user': '123', 'provider': {}, 'cookiecloud': True}, 'provider must be'),
		({'api_user': '123', 'provider': 'unknown', 'cookiecloud': True}, 'unknown provider'),
	],
)
async def test_invalid_target_fails_before_network(cloud_env, mock_cloud, monkeypatch, account, message):
	_, requests = mock_cloud
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([account]))
	with pytest.raises(CookieCloudError, match=message):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert requests == []


async def test_bearer_provider_sync_does_not_need_api_user(cloud_env, mock_cloud, monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"username":"u","password":"p"}]')
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert result.synced == 1
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[0]['cookiecloud_cookies'] == {
		'new_api_refresh': 'fixture-refresh'
	}


async def test_sync_stores_cloud_cookies_separately_and_skips_other_providers(cloud_env, mock_cloud, monkeypatch):
	accounts = [
		{
			'name': 'main',
			'email': 'user@example.test',
			'password': 'secret',
			'cookies': {'new_api_refresh': 'static-refresh'},
		},
		{'provider': 'agentrouter', 'api_user': '456', 'cookies': {'session': 'agent-session'}},
	]
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps(accounts))
	assert (await sync_cookiecloud_accounts(AppConfig.load_from_env())).synced == 1
	updated = json.loads(os.environ['ANYROUTER_ACCOUNTS'])
	assert updated[0] == {
		**accounts[0],
		'cookiecloud': True,
		'cookiecloud_cookies': {'new_api_refresh': 'fixture-refresh'},
	}
	assert updated[1] == accounts[1]
	loaded = load_accounts_config()
	assert loaded is not None
	assert loaded[0].cookiecloud is True
	assert loaded[0].cookies == {'new_api_refresh': 'static-refresh'}
	assert loaded[0].cookiecloud_cookies == {'new_api_refresh': 'fixture-refresh'}
	assert loaded[0].has_login_credentials()


async def test_duplicate_account_domain_rejected(cloud_env, mock_cloud, monkeypatch):
	_, requests = mock_cloud
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'api_user': '123'}, {'api_user': '456'}]))
	with pytest.raises(CookieCloudError, match='Multiple accounts'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert requests == []


async def test_duplicate_account_domain_non_strict_skips_host(cloud_env, mock_cloud, monkeypatch):
	accounts = [{'username': 'a', 'password': 'p'}, {'username': 'b', 'password': 'p'}]
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps(accounts))
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env(), strict=False)
	assert result.synced == 0 and 'Multiple accounts' in result.errors[0]


async def test_explicit_cookiecloud_wins_over_default(cloud_env, mock_cloud, monkeypatch):
	accounts = [{'username': 'a', 'password': 'p'}, {'username': 'b', 'password': 'p', 'cookiecloud': True}]
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps(accounts))
	assert (await sync_cookiecloud_accounts(AppConfig.load_from_env())).synced == 1
	updated = json.loads(os.environ['ANYROUTER_ACCOUNTS'])
	assert 'cookiecloud_cookies' not in updated[0]
	assert updated[1]['cookiecloud_cookies'] == {'new_api_refresh': 'fixture-refresh'}


async def test_explicit_opt_out_for_second_account(cloud_env, mock_cloud, monkeypatch):
	second = {'api_user': '456', 'cookiecloud': False, 'cookies': {'session': 'second'}}
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'api_user': '123'}, second]))
	assert (await sync_cookiecloud_accounts(AppConfig.load_from_env())).synced == 1
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[1] == second


async def test_no_selected_accounts_avoids_network(cloud_env, mock_cloud, monkeypatch):
	_, requests = mock_cloud
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"cookiecloud":false}]')
	assert (await sync_cookiecloud_accounts(AppConfig.load_from_env())).synced == 0
	assert requests == []


async def test_sync_custom_provider(cloud_env, mock_cloud, monkeypatch):
	monkeypatch.setenv('PROVIDERS', '{"custom":{"domain":"https://anyrouter.top"}}')
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"provider":"custom","api_user":"123","cookiecloud":true}]')
	assert (await sync_cookiecloud_accounts(AppConfig.load_from_env())).synced == 1
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[0]['cookiecloud_cookies'] == {'session': 'fixture-session'}


async def test_failed_sync_is_atomic(cloud_env, mock_cloud, monkeypatch):
	original = '[{"api_user":"123"},{"provider":"agentrouter","api_user":"456","cookiecloud":true}]'
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', original)
	with pytest.raises(CookieCloudError, match='No valid session for agentrouter.org'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert os.environ['ANYROUTER_ACCOUNTS'] == original


async def test_non_strict_sync_keeps_successful_hosts(cloud_env, mock_cloud, monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS', '[{"name":"a"},{"provider":"agentrouter","api_user":"456","cookiecloud":true}]'
	)
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env(), strict=False)
	assert result.synced == 1 and result.targets == 2
	assert 'No valid session for agentrouter.org' in result.errors[0]
	updated = json.loads(os.environ['ANYROUTER_ACCOUNTS'])
	assert updated[0]['cookiecloud_cookies'] == {'new_api_refresh': 'fixture-refresh'}
	assert updated[1]['cookiecloud'] is True and 'cookiecloud_cookies' not in updated[1]


async def test_non_strict_fetch_failure_keeps_accounts_loadable(cloud_env, mock_cloud, monkeypatch):
	install, _ = mock_cloud
	install(response=httpx.Response(502))
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps(
			[
				{'cookiecloud': True, 'username': 'u', 'password': 'p'},
				{'name': 'only-cloud', 'provider': 'agentrouter', 'api_user': '456', 'cookiecloud': True},
			]
		),
	)
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env(), strict=False)
	assert result.synced == 0 and result.errors == ['CookieCloud returned HTTP 502']
	accounts = load_accounts_config()
	assert accounts is not None and len(accounts) == 2
	assert accounts[0].has_login_credentials() and accounts[0].cookiecloud_cookies is None
	assert accounts[1].cookiecloud is True


async def test_non_strict_fetch_failure_single_default_account_stays_loadable(cloud_env, mock_cloud, monkeypatch):
	install, _ = mock_cloud
	install(response=httpx.Response(502))
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"name":"only-cloud"}]')
	result = await sync_cookiecloud_accounts(AppConfig.load_from_env(), strict=False)
	assert result.synced == 0 and result.errors == ['CookieCloud returned HTTP 502']
	accounts = load_accounts_config()
	assert accounts is not None and len(accounts) == 1
	assert accounts[0].cookiecloud is True


async def test_cookiecloud_refresh_not_shadowed_by_backup_access_token(monkeypatch):
	import checkin

	called_paths = []

	def handler(request: httpx.Request) -> httpx.Response:
		called_paths.append((request.method, request.url.path, request.headers.get('authorization')))
		if request.method == 'POST' and request.url.path == '/api/user/auth/refresh':
			return httpx.Response(
				200,
				json={'success': True, 'data': {'access_token': 'refreshed-jwt', 'user': {'id': 197608}}},
			)
		if request.method == 'GET' and request.url.path == '/api/user/self':
			assert request.headers['authorization'] == 'Bearer refreshed-jwt'
			return httpx.Response(200, json={'success': True, 'data': {'id': 197608, 'quota': 500000, 'used_quota': 0}})
		if request.method == 'POST' and request.url.path == '/api/user/checkin':
			assert request.headers['authorization'] == 'Bearer refreshed-jwt'
			return httpx.Response(200, json={'success': True, 'message': 'ok'})
		raise AssertionError(f'Unexpected request: {request.method} {request.url}')

	client_class = httpx.Client

	def make_client(**kwargs):
		kwargs.pop('http2', None)
		return client_class(**kwargs, transport=httpx.MockTransport(handler))

	monkeypatch.setattr(checkin.httpx, 'Client', make_client)
	provider = AppConfig.load_from_env().providers['anyrouter']
	account = _full_account()
	success, _, _ = checkin.run_check_in_requests(
		{'acw_tc': 'tc1', 'new_api_refresh': 'cloud-refresh'},
		account,
		'Main',
		provider,
		access_token=None,
	)
	assert success is True
	assert called_paths[0] == ('POST', '/api/user/auth/refresh', None)


def test_cli_writes_only_accounts_and_keeps_source(cloud_env, mock_cloud, monkeypatch, tmp_path, capsys):
	from scripts.sync_cookiecloud import main

	source = tmp_path / 'source.env'
	source.write_text('ANYROUTER_ACCOUNTS=[{"api_user":"123"}]\n', encoding='utf-8')
	target = tmp_path / 'target.env'
	target.write_text('# Keep this comment\nOTHER_SETTING=value\n', encoding='utf-8')
	monkeypatch.setattr('sys.argv', ['sync_cookiecloud.py', '--env-file', str(source), '--write-env', str(target)])
	assert main() == 0
	values = dotenv_values(target)
	assert values['OTHER_SETTING'] == 'value'
	accounts_str = values['ANYROUTER_ACCOUNTS']
	assert accounts_str is not None
	assert json.loads(accounts_str)[0]['cookiecloud_cookies'] == {'new_api_refresh': 'fixture-refresh'}
	assert '# Keep this comment' in target.read_text(encoding='utf-8')
	assert 'fixture-refresh' not in source.read_text(encoding='utf-8')
	assert 'fixture-refresh' not in capsys.readouterr().out


def test_cli_no_configuration_returns_failure(monkeypatch, tmp_path):
	from scripts.sync_cookiecloud import main

	monkeypatch.setattr('sys.argv', ['sync_cookiecloud.py', '--env-file', str(tmp_path / 'absent.env')])
	assert main() == 1


def test_cli_failed_fetch_does_not_write_file(cloud_env, mock_cloud, monkeypatch, tmp_path):
	from scripts.sync_cookiecloud import main

	install, _ = mock_cloud
	install(response=httpx.Response(500))
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"api_user":"123"}]')
	target = tmp_path / 'target.env'
	target.write_text('OTHER_SETTING=keep\n', encoding='utf-8')
	monkeypatch.setattr(
		'sys.argv', ['sync_cookiecloud.py', '--env-file', str(tmp_path / 'absent.env'), '--write-env', str(target)]
	)
	assert main() == 1
	assert target.read_text(encoding='utf-8') == 'OTHER_SETTING=keep\n'


# ---------------------------------------------------------------------------
# Per-account auth fallback chain
# ---------------------------------------------------------------------------


def _full_account():
	from utils.config import AccountConfig

	return AccountConfig(
		cookies={'new_api_refresh': 'static-refresh'},
		email='user@example.test',
		password='secret',
		access_token='static-token',
		cookiecloud=True,
		cookiecloud_cookies={'new_api_refresh': 'cloud-refresh'},
	)


def test_build_auth_methods_order():
	import checkin

	provider = AppConfig.load_from_env().providers['anyrouter']
	labels = [label for label, _ in checkin.build_auth_methods(_full_account(), 'A', provider)]
	assert labels == [
		'CookieCloud cookies',
		'username/email + password',
		'Bearer access_token',
		'new_api_refresh cookie',
	]


def test_build_auth_methods_ignores_cloud_cookies_when_disabled():
	import checkin

	account = _full_account()
	account.cookiecloud = False
	provider = AppConfig.load_from_env().providers['anyrouter']
	labels = [label for label, _ in checkin.build_auth_methods(account, 'A', provider)]
	assert 'CookieCloud cookies' not in labels


async def test_cookiecloud_takes_priority_over_email(monkeypatch):
	import checkin

	async def prepare(account_name, provider, cookies):
		assert cookies == {'new_api_refresh': 'cloud-refresh'}
		return {**cookies, 'waf': 'fresh'}

	async def forbidden_login(*args):
		pytest.fail('CookieCloud account must use synced cookies before email login')

	def requests(cookies, *args, **kwargs):
		assert cookies == {'new_api_refresh': 'cloud-refresh', 'waf': 'fresh'}
		return True, None, None

	monkeypatch.setattr(checkin, 'prepare_cookies', prepare)
	monkeypatch.setattr(checkin, 'login_with_credentials', forbidden_login)
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	assert await checkin.check_in_account(_full_account(), 0, AppConfig.load_from_env()) == (True, None, None)


async def test_falls_back_to_password_when_cookiecloud_fails(monkeypatch):
	import checkin
	from utils.browser import BrowserLoginResult

	attempts = []

	async def prepare(account_name, provider, cookies):
		return dict(cookies)

	async def login(*args):
		return BrowserLoginResult(cookies={'new_api_refresh': 'login-refresh'}, api_user='197608', access_token='jwt')

	def requests(cookies, *args, **kwargs):
		attempts.append((cookies, kwargs['access_token']))
		if cookies.get('new_api_refresh') == 'cloud-refresh':
			return False, {'success': False, 'error': 'refresh rotated', 'status_code': 401}, None
		return True, {'success': True}, {'success': True}

	monkeypatch.setattr(checkin, 'prepare_cookies', prepare)
	monkeypatch.setattr(checkin, 'login_with_credentials', login)
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	success, before, after = await checkin.check_in_account(_full_account(), 0, AppConfig.load_from_env())
	assert success is True and before == {'success': True}
	assert attempts == [({'new_api_refresh': 'cloud-refresh'}, None), ({'new_api_refresh': 'login-refresh'}, 'jwt')]


async def test_tries_every_method_and_returns_last_failure(monkeypatch):
	import checkin

	attempts = []

	async def prepare(account_name, provider, cookies):
		return dict(cookies)

	async def failed_login(*args):
		return None

	def requests(cookies, *args, **kwargs):
		attempts.append(kwargs['access_token'] or cookies['new_api_refresh'])
		return False, {'success': False, 'error': f'fail-{len(attempts)}'}, None

	monkeypatch.setattr(checkin, 'prepare_cookies', prepare)
	monkeypatch.setattr(checkin, 'login_with_credentials', failed_login)
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	success, before, _ = await checkin.check_in_account(_full_account(), 0, AppConfig.load_from_env())
	assert success is False and before == {'success': False, 'error': 'fail-3'}
	assert attempts == ['cloud-refresh', 'static-token', 'static-refresh']


async def test_resolver_exception_falls_through(monkeypatch):
	import checkin
	from utils.config import AccountConfig

	account = AccountConfig(username='u', password='p', cookies={'new_api_refresh': 'static-refresh'})

	async def boom(*args):
		raise RuntimeError('browser crashed')

	async def prepare(account_name, provider, cookies):
		return dict(cookies)

	monkeypatch.setattr(checkin, 'login_with_credentials', boom)
	monkeypatch.setattr(checkin, 'prepare_cookies', prepare)
	monkeypatch.setattr(checkin, 'run_check_in_requests', lambda cookies, *a, **k: (True, None, None))
	assert await checkin.check_in_account(account, 0, AppConfig.load_from_env()) == (True, None, None)


async def test_no_usable_auth_method_fails_account():
	import checkin
	from utils.config import AccountConfig

	account = AccountConfig(cookiecloud=True)
	assert await checkin.check_in_account(account, 0, AppConfig.load_from_env()) == (False, None, None)


async def test_main_syncs_before_loading_accounts(cloud_env, mock_cloud, monkeypatch):
	import checkin

	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"name":"main"}]')
	seen = []

	async def check_account(account, index, config):
		seen.append(account)
		return True, None, None

	monkeypatch.setattr(checkin, 'check_in_account', check_account)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	with pytest.raises(SystemExit) as exc:
		await checkin.main()
	assert exc.value.code == 0
	assert len(seen) == 1
	assert seen[0].cookiecloud_cookies == {'new_api_refresh': 'fixture-refresh'}
	assert seen[0].cookiecloud is True


async def test_main_continues_with_other_auth_when_sync_fails(cloud_env, mock_cloud, monkeypatch):
	import checkin

	install, _ = mock_cloud
	install(response=httpx.Response(502))
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"cookiecloud":true,"username":"u","password":"p"}]')
	notifications = []
	seen = []

	async def check_account(account, index, config):
		seen.append(account)
		return True, None, None

	monkeypatch.setattr(checkin, 'check_in_account', check_account)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	monkeypatch.setattr(checkin.notify, 'push_message', lambda *args, **kwargs: notifications.append(args))
	with pytest.raises(SystemExit) as exc:
		await checkin.main()
	assert exc.value.code == 0
	assert len(seen) == 1 and seen[0].has_login_credentials()
	assert 'CookieCloud sync failed' in notifications[0][1]
	assert 'HTTP 502' in notifications[0][1]
