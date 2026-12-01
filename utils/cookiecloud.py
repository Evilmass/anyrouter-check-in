"""Fetch CookieCloud sessions and inject them into ANYROUTER_ACCOUNTS."""

import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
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


def find_auth_cookies(cookie_data: dict, hostname: str, *, bearer: bool = False) -> dict[str, str]:
	"""Extract auth cookies for a hostname.

	New API v1.0+ Bearer providers (e.g. anyrouter) only accept the rotating ``new_api_refresh`` cookie;
	the legacy ``session`` cookie is no longer an accepted credential there, so it is not used as fallback.
	Legacy session-mode providers use the root-path ``session`` cookie.
	"""
	if not bearer:
		return {'session': find_session(cookie_data, hostname)}

	candidates, seen_domains, expired_count = _find_cookie_candidates(
		cookie_data,
		hostname,
		REFRESH_COOKIE_NAME,
		REFRESH_COOKIE_PATHS,
	)
	if not candidates:
		seen = ', '.join(sorted(seen_domains)) or 'none'
		raise CookieCloudError(
			f'No valid {REFRESH_COOKIE_NAME} for {hostname}; log in and sync the CookieCloud extension '
			f'({REFRESH_COOKIE_NAME} domains seen in data: {seen}; expired/skipped matches: {expired_count})'
		)
	if len(candidates) > 1:
		raise CookieCloudError(
			f'Multiple {REFRESH_COOKIE_NAME} cookies for {hostname}; keep one active browser account in CookieCloud'
		)
	value, expires = next(iter(candidates.items()))
	_log_matched_cookie(hostname, REFRESH_COOKIE_NAME, value, expires)
	return {REFRESH_COOKIE_NAME: value}


@dataclass
class CookieCloudSyncResult:
	"""Outcome of a CookieCloud sync run."""

	synced: int = 0
	targets: int = 0
	errors: list[str] = field(default_factory=list)


def _read_cookiecloud_settings() -> tuple[str, str, str] | None:
	keys = ('COOKIE_CLOUD_HOST', 'COOKIE_CLOUD_UUID', 'COOKIE_CLOUD_PASSWORD')
	values = [os.getenv(key, '') for key in keys]
	values[0] = values[0].strip()
	values[1] = values[1].strip()
	if not any(values):
		return None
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
	return host, uuid, password


def _select_targets(
	accounts: list[dict], app_config: AppConfig, *, strict: bool, errors: list[str]
) -> dict[str, tuple[dict, bool]]:
	"""Pick at most one account per hostname; explicit ``cookiecloud: true`` wins over the anyrouter default."""

	def fail(message: str) -> None:
		if strict:
			raise CookieCloudError(message)
		errors.append(message)

	by_host: dict[str, list[tuple[dict, bool, bool]]] = {}
	for index, account in enumerate(accounts):
		provider_name = account.get('provider', 'anyrouter')
		if not isinstance(provider_name, str):
			fail(f'Account {index + 1}: provider must be a string')
			continue
		explicit = account.get('cookiecloud')
		enabled = explicit if explicit is not None else provider_name == 'anyrouter'
		if not isinstance(enabled, bool):
			fail(f'Account {index + 1}: cookiecloud must be true or false')
			continue
		if not enabled:
			continue
		provider = app_config.get_provider(provider_name)
		if not provider:
			fail(f'Account {index + 1}: unknown provider')
			continue
		hostname = urlparse(provider.domain).hostname
		if not hostname:
			fail(f'Account {index + 1}: provider domain must contain a hostname')
			continue
		bearer = provider.uses_bearer_auth()
		# api_user is only needed for legacy session auth (new-api-user header); Bearer providers resolve it via refresh.
		if not bearer and not account.get('api_user'):
			fail(f'Account {index + 1}: CookieCloud session login requires api_user for provider "{provider_name}"')
			continue
		by_host.setdefault(hostname, []).append((account, bearer, explicit is True))

	targets: dict[str, tuple[dict, bool]] = {}
	for hostname, candidates in by_host.items():
		explicit_candidates = [c for c in candidates if c[2]]
		chosen = explicit_candidates or candidates
		if len(chosen) > 1:
			fail(
				f'Multiple accounts use {hostname}; set cookiecloud=false on accounts that should not sync '
				f'(CookieCloud skipped for {hostname})'
			)
			continue
		account, bearer, _ = chosen[0]
		targets[hostname] = (account, bearer)
	return targets


async def sync_cookiecloud_accounts(app_config: AppConfig, *, strict: bool = True) -> CookieCloudSyncResult:
	"""Fetch CookieCloud and store auth cookies as ``cookiecloud_cookies`` on each target account.

	Static ``cookies`` are left untouched so they remain available as a separate fallback auth method.

	strict=True (CLI): any error raises CookieCloudError and the environment stays unchanged.
	strict=False (check-in): errors are collected in ``result.errors``; selected accounts are still marked
	``cookiecloud: true`` so they stay loadable and can fall back to other auth methods.
	"""
	result = CookieCloudSyncResult()
	try:
		settings = _read_cookiecloud_settings()
	except CookieCloudError as exc:
		if strict:
			raise
		result.errors.append(str(exc))
		settings = None
		configured = True
	else:
		configured = settings is not None
	if not configured:
		return result

	try:
		accounts = json.loads(os.getenv('ANYROUTER_ACCOUNTS', ''))
	except ValueError as exc:
		if strict:
			raise CookieCloudError('ANYROUTER_ACCOUNTS must be a JSON array before CookieCloud sync') from exc
		result.errors.append('ANYROUTER_ACCOUNTS must be a JSON array before CookieCloud sync')
		return result
	if not isinstance(accounts, list) or not all(isinstance(account, dict) for account in accounts):
		if strict:
			raise CookieCloudError('ANYROUTER_ACCOUNTS must be a JSON array of account objects')
		result.errors.append('ANYROUTER_ACCOUNTS must be a JSON array of account objects')
		return result

	targets = _select_targets(accounts, app_config, strict=strict, errors=result.errors)
	result.targets = len(targets)
	if not targets:
		return result

	data: dict | None = None
	if settings is not None:
		try:
			data = await fetch_cookiecloud(*settings)
		except CookieCloudError as exc:
			if strict:
				raise
			result.errors.append(str(exc))

	for hostname, (account, bearer) in targets.items():
		account['cookiecloud'] = True
		if data is None:
			continue
		try:
			auth_cookies = find_auth_cookies(data['cookie_data'], hostname, bearer=bearer)
		except CookieCloudError as exc:
			if strict:
				raise
			result.errors.append(str(exc))
			continue
		account['cookiecloud_cookies'] = auth_cookies
		result.synced += 1
		print(
			f'[CookieCloud] {hostname}: auth cookies stored for account '
			f'(name={account.get("name")!r}, cookie keys={sorted(auth_cookies.keys())})'
		)
	os.environ['ANYROUTER_ACCOUNTS'] = json.dumps(accounts, ensure_ascii=False, separators=(',', ':'))
	return result
