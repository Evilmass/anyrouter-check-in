import json
import os

import httpx
import pytest
from dotenv import dotenv_values

from utils.config import AppConfig, load_accounts_config
from utils.cookiecloud import (
	CookieCloudError,
	decrypt_cookiecloud,
	fetch_cookiecloud,
	find_session,
	sync_cookiecloud_accounts,
)

# Generated independently with Node's crypto AES-256-CBC and OpenSSL key derivation.
ENCRYPTED = (
	'U2FsdGVkX18xMjM0NTY3ONB+KWiZfvnN5wAPI/p5gdjsUTcg2usMVI91kplX1NGPdJX8WlZTC0OKqBxhNrzA'
	'xweU8TBPfVU1YU9Am1pxASXKRT+Tbq9vEwkQTkOm5AjkzbZKIr5xpNuIzDrjeAPLMgVn0ezJUnQ5hQwBMcVl'
	'lLegRgVwEyZJtxOgzXCcDvAx'
)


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
			return response or httpx.Response(200, json={'encrypted': ENCRYPTED})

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


async def test_disabled_sync_does_not_change_environment(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', 'original')
	assert await sync_cookiecloud_accounts(AppConfig.load_from_env()) == 0
	assert os.environ['ANYROUTER_ACCOUNTS'] == 'original'


def test_account_loader_rejects_non_boolean_cookiecloud(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"api_user":"123","cookies":{"session":"old"},"cookiecloud":"false"}]')
	assert load_accounts_config() is None


async def test_partial_config_fails(monkeypatch):
	monkeypatch.setenv('COOKIE_CLOUD_HOST', 'http://cookiecloud.test')
	with pytest.raises(CookieCloudError, match='requires'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())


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
		({'email': 'user@example.test', 'password': 'secret'}, 'requires api_user'),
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


async def test_sync_injects_session_preserves_fields_and_skips_other_providers(cloud_env, mock_cloud, monkeypatch):
	accounts = [
		{
			'name': 'main',
			'api_user': '123',
			'email': 'user@example.test',
			'password': 'secret',
			'cookies': {'other': 'ok'},
		},
		{'provider': 'agentrouter', 'api_user': '456', 'cookies': {'session': 'agent-session'}},
	]
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps(accounts))
	assert await sync_cookiecloud_accounts(AppConfig.load_from_env()) == 1
	updated = json.loads(os.environ['ANYROUTER_ACCOUNTS'])
	assert updated[0] == {**accounts[0], 'cookies': {'other': 'ok', 'session': 'fixture-session'}, 'cookiecloud': True}
	assert updated[1] == accounts[1]
	loaded = load_accounts_config()
	assert loaded is not None
	assert loaded[0].cookiecloud is True
	assert loaded[0].has_login_credentials()


async def test_sync_accepts_cookie_header_string(cloud_env, mock_cloud, monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'api_user': '123', 'cookies': 'other=a=b; session=old'}]))
	await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[0]['cookies'] == {'other': 'a=b', 'session': 'fixture-session'}


@pytest.mark.parametrize('cookies', [[], False, 123])
async def test_sync_rejects_invalid_cookie_type(cloud_env, mock_cloud, monkeypatch, cookies):
	original = json.dumps([{'api_user': '123', 'cookies': cookies}])
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', original)
	with pytest.raises(CookieCloudError, match='cookies must be'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert os.environ['ANYROUTER_ACCOUNTS'] == original


async def test_duplicate_account_domain_rejected(cloud_env, mock_cloud, monkeypatch):
	_, requests = mock_cloud
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'api_user': '123'}, {'api_user': '456'}]))
	with pytest.raises(CookieCloudError, match='Multiple accounts'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert requests == []


async def test_explicit_opt_out_for_second_account(cloud_env, mock_cloud, monkeypatch):
	second = {'api_user': '456', 'cookiecloud': False, 'cookies': {'session': 'second'}}
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'api_user': '123'}, second]))
	assert await sync_cookiecloud_accounts(AppConfig.load_from_env()) == 1
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[1] == second


async def test_no_selected_accounts_avoids_network(cloud_env, mock_cloud, monkeypatch):
	_, requests = mock_cloud
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"cookiecloud":false}]')
	assert await sync_cookiecloud_accounts(AppConfig.load_from_env()) == 0
	assert requests == []


async def test_sync_custom_provider(cloud_env, mock_cloud, monkeypatch):
	monkeypatch.setenv('PROVIDERS', '{"custom":{"domain":"https://anyrouter.top"}}')
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"provider":"custom","api_user":"123","cookiecloud":true}]')
	assert await sync_cookiecloud_accounts(AppConfig.load_from_env()) == 1
	assert json.loads(os.environ['ANYROUTER_ACCOUNTS'])[0]['cookies']['session'] == 'fixture-session'


async def test_failed_sync_is_atomic(cloud_env, mock_cloud, monkeypatch):
	original = '[{"api_user":"123"},{"provider":"agentrouter","api_user":"456","cookiecloud":true}]'
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', original)
	with pytest.raises(CookieCloudError, match='No valid session for agentrouter.org'):
		await sync_cookiecloud_accounts(AppConfig.load_from_env())
	assert os.environ['ANYROUTER_ACCOUNTS'] == original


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
	assert json.loads(accounts_str)[0]['cookies']['session'] == 'fixture-session'
	assert '# Keep this comment' in target.read_text(encoding='utf-8')
	assert 'fixture-session' not in source.read_text(encoding='utf-8')
	assert 'fixture-session' not in capsys.readouterr().out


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


async def test_cookiecloud_session_takes_priority_over_email(monkeypatch):
	import checkin
	from utils.config import AccountConfig

	account = AccountConfig(
		cookies={'session': 'cloud-session'},
		api_user='123',
		email='user@example.test',
		password='secret',
		cookiecloud=True,
	)

	async def prepare(account_name, provider, cookies):
		assert cookies == {'session': 'cloud-session'}
		return {**cookies, 'waf': 'fresh'}

	async def forbidden_login(*args):
		pytest.fail('CookieCloud account must use synced session instead of email login')

	def requests(cookies, *args, **kwargs):
		assert cookies == {'session': 'cloud-session', 'waf': 'fresh'}
		return True, None, None

	monkeypatch.setattr(checkin, 'prepare_cookies', prepare)
	monkeypatch.setattr(checkin, 'login_with_credentials', forbidden_login)
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	assert await checkin.check_in_account(account, 0, AppConfig.load_from_env()) == (True, None, None)


async def test_email_login_keeps_priority_when_cookiecloud_disabled(monkeypatch):
	import checkin
	from utils.browser import BrowserLoginResult
	from utils.config import AccountConfig

	account = AccountConfig(
		cookies={'session': 'old-session'}, api_user='123', email='user@example.test', password='secret'
	)

	async def login(*args):
		return BrowserLoginResult(cookies={'session': 'email-session'}, api_user='456')

	def requests(cookies, *args, **kwargs):
		assert cookies == {'session': 'email-session'}
		assert kwargs['api_user_override'] == '456'
		return True, None, None

	monkeypatch.setattr(checkin, 'login_with_credentials', login)
	monkeypatch.setattr(checkin, 'run_check_in_requests', requests)
	assert await checkin.check_in_account(account, 0, AppConfig.load_from_env()) == (True, None, None)


async def test_main_syncs_before_loading_accounts(cloud_env, mock_cloud, monkeypatch):
	import checkin

	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"api_user":"123"}]')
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
	assert seen[0].cookies == {'session': 'fixture-session'}
	assert seen[0].cookiecloud is True


async def test_main_notifies_and_exits_on_sync_error(cloud_env, mock_cloud, monkeypatch):
	import checkin

	install, _ = mock_cloud
	install(response=httpx.Response(503))
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"api_user":"123"}]')
	notifications = []
	monkeypatch.setattr(checkin.notify, 'push_message', lambda *args, **kwargs: notifications.append(args))
	with pytest.raises(SystemExit) as exc:
		await checkin.main()
	assert exc.value.code == 1
	assert 'CookieCloud sync failed' in notifications[0][1]
	assert 'HTTP 503' in notifications[0][1]
