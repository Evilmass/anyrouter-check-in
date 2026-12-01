import json

from utils.config import AppConfig, ProviderConfig, load_accounts_config


def test_builtin_provider_profile_persistence_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()

	anyrouter = config.providers['anyrouter']
	assert anyrouter.persist_profile is True
	assert anyrouter.login_path == '/sign-in'
	assert anyrouter.login_api_path == '/api/user/login?turnstile='
	assert anyrouter.refresh_path == '/api/user/auth/refresh'
	assert anyrouter.logout_path == '/api/user/auth/logout'
	assert anyrouter.sign_in_path == '/api/user/checkin'
	assert anyrouter.auth_mode == 'bearer'
	assert anyrouter.uses_bearer_auth() is True

	agentrouter = config.providers['agentrouter']
	assert agentrouter.persist_profile is False
	assert agentrouter.login_path == '/login'
	assert agentrouter.sign_in_path is None
	assert agentrouter.auth_mode == 'session'
	assert agentrouter.uses_bearer_auth() is False


def test_provider_profile_persistence_can_override_builtin(monkeypatch):
	monkeypatch.setenv(
		'PROVIDERS',
		json.dumps(
			{
				'anyrouter': {'domain': 'https://anyrouter.top', 'persist_profile': False},
				'agentrouter': {'domain': 'https://agentrouter.org', 'persist_profile': True},
			}
		),
	)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is False
	assert config.providers['agentrouter'].persist_profile is True


def test_custom_provider_profile_persistence_defaults_to_false(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'custom': {'domain': 'https://custom.example.com'}}))

	config = AppConfig.load_from_env()

	assert config.providers['custom'].persist_profile is False


def test_provider_from_dict_inherits_profile_persistence_from_defaults():
	defaults = ProviderConfig(name='custom', domain='https://old.example.com', persist_profile=True)

	provider = ProviderConfig.from_dict(
		'custom',
		{'domain': 'https://new.example.com'},
		defaults=defaults,
	)

	assert provider.persist_profile is True


def test_load_accounts_config_supports_username_password_and_access_token(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps(
			[
				{'name': 'user-login', 'username': 'linuxdo_197608', 'password': 'secret'},
				{'name': 'token-login', 'access_token': 'jwt-token'},
				{'name': 'refresh-login', 'cookies': {'new_api_refresh': 'refresh-val'}},
			]
		),
	)

	accounts = load_accounts_config()

	assert accounts is not None
	assert len(accounts) == 3
	assert accounts[0].get_login_identifier() == 'linuxdo_197608'
	assert accounts[0].has_login_credentials() is True
	assert accounts[1].access_token == 'jwt-token'
	assert accounts[2].cookies == {'new_api_refresh': 'refresh-val'}
