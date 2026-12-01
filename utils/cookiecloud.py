"""Fetch CookieCloud sessions and inject them into ANYROUTER_ACCOUNTS."""

import base64
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import httpx
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from utils.config import AppConfig


class CookieCloudError(ValueError):
	"""CookieCloud configuration, transport or session data is invalid."""


def decrypt_cookiecloud(uuid: str, password: str, encrypted: str) -> dict:
	"""Decode CryptoJS AES passphrase encryption (OpenSSL Salted__ format)."""
	try:
		payload = base64.b64decode(encrypted, validate=True)
		if len(payload) < 32 or payload[:8] != b'Salted__':
			raise ValueError('Invalid encrypted envelope')
		passphrase = hashlib.md5(f'{uuid}-{password}'.encode(), usedforsecurity=False).hexdigest()[:16].encode()
		salt = payload[8:16]
		# CryptoJS derives a 32-byte AES key and 16-byte IV with EVP_BytesToKey.
		key_iv = b''
		block = b''
		while len(key_iv) < 48:
			block = hashlib.md5(block + passphrase + salt, usedforsecurity=False).digest()
			key_iv += block
		decryptor = Cipher(algorithms.AES(key_iv[:32]), modes.CBC(key_iv[32:48])).decryptor()
		padded = decryptor.update(payload[16:]) + decryptor.finalize()
		unpadder = padding.PKCS7(128).unpadder()
		plaintext = unpadder.update(padded) + unpadder.finalize()
		data = json.loads(plaintext)
		if not isinstance(data, dict) or not isinstance(data.get('cookie_data'), dict):
			raise ValueError('Missing cookie_data')
		return data
	except (ValueError, TypeError, UnicodeError) as exc:
		raise CookieCloudError('CookieCloud decryption failed; check UUID, password and encrypted data') from exc


async def fetch_cookiecloud(host: str, uuid: str, password: str) -> dict:
	url = f'{host.rstrip("/")}/get/{quote(uuid, safe="")}'
	try:
		# A LAN CookieCloud should not be routed through the check-in HTTP proxy.
		async with httpx.AsyncClient(timeout=30, trust_env=False) as client:
			response = await client.get(url)
			response.raise_for_status()
			data = response.json()
	except httpx.HTTPStatusError as exc:
		raise CookieCloudError(f'CookieCloud returned HTTP {exc.response.status_code}') from exc
	except httpx.RequestError as exc:
		raise CookieCloudError('Unable to reach CookieCloud server') from exc
	except ValueError as exc:
		raise CookieCloudError('CookieCloud returned invalid JSON') from exc
	if not isinstance(data, dict) or not isinstance(data.get('encrypted'), str):
		raise CookieCloudError('CookieCloud response is missing encrypted data')
	result = decrypt_cookiecloud(uuid, password, data['encrypted'])
	cookie_data = result.get('cookie_data', {})
	group_count = len(cookie_data) if isinstance(cookie_data, dict) else 0
	domains_seen: set[str] = set()
	if isinstance(cookie_data, dict):
		for items in cookie_data.values():
			if not isinstance(items, list):
				continue
			for cookie in items:
				if isinstance(cookie, dict) and isinstance(cookie.get('domain'), str):
					domains_seen.add(cookie['domain'].lstrip('.').lower())
	print(
		f'[CookieCloud] Fetched data: {group_count} group(s), '
		f'{len(domains_seen)} distinct cookie domain(s): {sorted(domains_seen) or "none"}'
	)
	return result


REFRESH_COOKIE_NAME = 'new_api_refresh'
REFRESH_COOKIE_PATHS = ('/api/user/auth', '/api/user/auth/', '/')


def _find_cookie_candidates(
	cookie_data: dict,
	hostname: str,
	cookie_name: str,
	allowed_paths: tuple[str, ...],
) -> tuple[dict[str, float | None], set[str], int]:
	candidates: dict[str, float | None] = {}
	seen_domains: set[str] = set()
	expired_count = 0
	for items in cookie_data.values():
		if not isinstance(items, list):
			continue
		for cookie in items:
			if not isinstance(cookie, dict) or cookie.get('name') != cookie_name:
				continue
			domain = cookie.get('domain')
			value = cookie.get('value')
			if not isinstance(domain, str) or not isinstance(value, str) or not value:
				continue
			domain = domain.lstrip('.').lower()
			seen_domains.add(domain)
			if hostname != domain and (cookie.get('hostOnly') or not hostname.endswith(f'.{domain}')):
				continue
			if cookie.get('path', '/') not in allowed_paths:
				continue
			expires = cookie.get('expirationDate')
			if isinstance(expires, (int, float)) and expires > 0 and expires <= time.time():
				expired_count += 1
				continue
			candidates[value] = expires if isinstance(expires, (int, float)) else None
	return candidates, seen_domains, expired_count


def _log_matched_cookie(hostname: str, cookie_name: str, value: str, expires: float | None) -> None:
	masked = f'{value[:6]}...{value[-4:]}' if len(value) > 10 else '***'
	if isinstance(expires, (int, float)) and expires > 0:
		expiry_str = datetime.fromtimestamp(expires, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
		remaining_hours = (expires - time.time()) / 3600
		print(
			f'[CookieCloud] {hostname}: matched {cookie_name} {masked} (len={len(value)}), '
			f'expires {expiry_str} (~{remaining_hours:.1f}h remaining)'
		)
	else:
		print(
			f'[CookieCloud] {hostname}: matched {cookie_name} {masked} (len={len(value)}), '
			f'no expiration set (session cookie)'
		)


def find_session(cookie_data: dict, hostname: str) -> str:
	"""Match the actual cookie domain, ignore expired cookies and reject ambiguity."""
	candidates, seen_domains, expired_count = _find_cookie_candidates(cookie_data, hostname, 'session', ('/',))
	if not candidates:
		seen = ', '.join(sorted(seen_domains)) or 'none'
		raise CookieCloudError(
			f'No valid session for {hostname}; log in and sync the CookieCloud extension '
			f'(session-cookie domains seen in data: {seen}; expired/skipped matches: {expired_count})'
		)
	if len(candidates) > 1:
		raise CookieCloudError(f'Multiple sessions for {hostname}; keep one active browser account in CookieCloud')
	value, expires = next(iter(candidates.items()))
	_log_matched_cookie(hostname, 'session', value, expires)
	return value


def find_auth_cookies(cookie_data: dict, hostname: str, *, prefer_refresh: bool = False) -> dict[str, str]:
	"""Extract auth cookies for a hostname, supporting New API v1.0 new_api_refresh and legacy session."""
	if prefer_refresh:
		candidates, _, _ = _find_cookie_candidates(
			cookie_data,
			hostname,
			REFRESH_COOKIE_NAME,
			REFRESH_COOKIE_PATHS,
		)
		if len(candidates) > 1:
			raise CookieCloudError(
				f'Multiple {REFRESH_COOKIE_NAME} cookies for {hostname}; keep one active browser account in CookieCloud'
			)
		if len(candidates) == 1:
			value, expires = next(iter(candidates.items()))
			_log_matched_cookie(hostname, REFRESH_COOKIE_NAME, value, expires)
			return {REFRESH_COOKIE_NAME: value}

	return {'session': find_session(cookie_data, hostname)}


async def sync_cookiecloud_accounts(app_config: AppConfig) -> int:
	"""Update the process environment atomically, preserving other account fields."""
	keys = ('COOKIE_CLOUD_HOST', 'COOKIE_CLOUD_UUID', 'COOKIE_CLOUD_PASSWORD')
	values = [os.getenv(key, '') for key in keys]
	values[0] = values[0].strip()
	values[1] = values[1].strip()
	if not any(values):
		return 0
	if not all(values):
		raise CookieCloudError(f'CookieCloud requires {", ".join(keys)}')
	host, uuid, password = values
	try:
		server = urlparse(host)
		if server.scheme not in ('http', 'https') or not server.hostname or server.query or server.fragment:
			raise ValueError('Invalid server URL')
		server.port
	except ValueError as exc:
		raise CookieCloudError('COOKIE_CLOUD_HOST must be an HTTP(S) URL without query or fragment') from exc
	try:
		accounts = json.loads(os.getenv('ANYROUTER_ACCOUNTS', ''))
	except ValueError as exc:
		raise CookieCloudError('ANYROUTER_ACCOUNTS must be a JSON array before CookieCloud sync') from exc
	if not isinstance(accounts, list) or not all(isinstance(account, dict) for account in accounts):
		raise CookieCloudError('ANYROUTER_ACCOUNTS must be a JSON array of account objects')

	targets: dict[str, tuple[dict, bool]] = {}
	for index, account in enumerate(accounts):
		provider_name = account.get('provider', 'anyrouter')
		if not isinstance(provider_name, str):
			raise CookieCloudError(f'Account {index + 1}: provider must be a string')
		enabled = account.get('cookiecloud', provider_name == 'anyrouter')
		if not isinstance(enabled, bool):
			raise CookieCloudError(f'Account {index + 1}: cookiecloud must be true or false')
		if not enabled:
			continue
		provider = app_config.get_provider(provider_name)
		if not provider:
			raise CookieCloudError(f'Account {index + 1}: unknown provider')
		hostname = urlparse(provider.domain).hostname
		if not hostname:
			raise CookieCloudError(f'Account {index + 1}: provider domain must contain a hostname')
		if hostname in targets:
			raise CookieCloudError(
				f'Multiple accounts use {hostname}; set cookiecloud=false on accounts that should not sync'
			)
		if not account.get('api_user'):
			raise CookieCloudError(f'Account {index + 1}: CookieCloud session login requires api_user')
		targets[hostname] = (account, provider.uses_bearer_auth())
	if not targets:
		return 0

	data = await fetch_cookiecloud(host, uuid, password)
	for hostname, (account, prefer_refresh) in targets.items():
		cookies = account.get('cookies')
		if cookies is None:
			cookies = {}
		if isinstance(cookies, str):
			cookies = dict(part.strip().split('=', 1) for part in cookies.split(';') if '=' in part)
		if not isinstance(cookies, dict):
			raise CookieCloudError('Account cookies must be a JSON object or cookie header string')
		auth_cookies = find_auth_cookies(data['cookie_data'], hostname, prefer_refresh=prefer_refresh)
		account['cookies'] = {**cookies, **auth_cookies}
		account['cookiecloud'] = True
		print(
			f'[CookieCloud] {hostname}: session merged into account '
			f'(api_user={account.get("api_user")!r}, cookie keys={sorted(account["cookies"].keys())})'
		)
	os.environ['ANYROUTER_ACCOUNTS'] = json.dumps(accounts, ensure_ascii=False, separators=(',', ':'))
	return len(targets)
