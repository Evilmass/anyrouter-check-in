#!/usr/bin/env python3
"""
AnyRouter.top 自动签到脚本
"""

import asyncio
import hashlib
import json
import os
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse

if hasattr(sys.stdout, 'reconfigure'):
	sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, 'reconfigure'):
	sys.stderr.reconfigure(line_buffering=True)

import httpx
from cloakbrowser import launch_async
from dotenv import load_dotenv

from utils.browser import (
	BrowserLoginResult,
	extract_auth_bundle,
	extract_bearer_token,
	has_session_cookie,
	is_logged_in,
	launch_login_context,
	load_browser_login_settings,
	login_with_email_form,
	navigate_login_page,
	prepare_browser_page,
	save_login_screenshot,
	take_pending_screenshots,
	verify_browser_login_session,
	wait_for_waf_ready,
)
from utils.config import AccountConfig, AppConfig, load_accounts_config
from utils.cookiecloud import CookieCloudError, sync_cookiecloud_accounts
from utils.debug import debug_print, is_debug_enabled
from utils.notify import notify
from utils.proxy import get_playwright_proxy, get_proxy_server

load_dotenv()
load_dotenv('.dev.env')

BALANCE_HASH_FILE = 'balance_hash.txt'


def load_balance_hash():
	"""加载余额hash"""
	try:
		if os.path.exists(BALANCE_HASH_FILE):
			with open(BALANCE_HASH_FILE, 'r', encoding='utf-8') as f:
				return f.read().strip()
	except Exception:  # nosec B110
		pass
	return None


def save_balance_hash(balance_hash):
	"""保存余额hash"""
	try:
		with open(BALANCE_HASH_FILE, 'w', encoding='utf-8') as f:
			f.write(balance_hash)
	except Exception as e:
		print(f'Warning: Failed to save balance hash: {e}')


def generate_balance_hash(balances):
	"""生成余额数据的hash"""
	simple_balances = (
		{k: {'quota': v.get('quota'), 'used': v.get('used')} for k, v in balances.items()} if balances else {}
	)
	balance_json = json.dumps(simple_balances, sort_keys=True, separators=(',', ':'))
	return hashlib.sha256(balance_json.encode('utf-8')).hexdigest()[:16]


def parse_cookies(cookies_data):
	"""解析 cookies 数据"""
	if isinstance(cookies_data, dict):
		return cookies_data

	if isinstance(cookies_data, str):
		cookies_dict = {}
		for cookie in cookies_data.split(';'):
			if '=' in cookie:
				key, value = cookie.strip().split('=', 1)
				cookies_dict[key] = value
		return cookies_dict
	return {}


async def get_waf_cookies_with_browser(
	account_name: str,
	login_url: str,
	required_cookies: list[str],
	*,
	use_proxy: bool = False,
):
	"""使用浏览器获取 WAF cookies"""
	print(f'[PROCESSING] {account_name}: Starting browser to get WAF cookies...')

	launch_kwargs: dict = {'headless': True}
	proxy = get_playwright_proxy(use_proxy=use_proxy)
	if proxy:
		launch_kwargs['proxy'] = proxy
	browser = await launch_async(**launch_kwargs)

	try:
		page = await browser.new_page()
		await prepare_browser_page(page)
		print(f'[PROCESSING] {account_name}: Access login page to get initial cookies...')

		await page.goto(login_url, wait_until='domcontentloaded')
		await wait_for_waf_ready(page)

		cookies = await page.context.cookies()

		waf_cookies = {}
		for cookie in cookies:
			cookie_name = cookie.get('name')
			cookie_value = cookie.get('value')
			if cookie_name in required_cookies and cookie_value is not None:
				waf_cookies[cookie_name] = cookie_value

		print(f'[INFO] {account_name}: Got {len(waf_cookies)} WAF cookies')

		missing_cookies = [c for c in required_cookies if c not in waf_cookies]

		if missing_cookies:
			print(f'[FAILED] {account_name}: Missing WAF cookies: {missing_cookies}')
			await browser.close()
			return None

		print(f'[SUCCESS] {account_name}: Successfully got all WAF cookies')
		await browser.close()
		return waf_cookies

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred while getting WAF cookies: {e}')
		await browser.close()
		return None


DEFAULT_USER_AGENT = (
	'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36'
)
REFRESH_COOKIE_NAME = 'new_api_refresh'
REFRESH_COOKIE_PATH = '/api/user/auth'
_API_LOGIN_FATAL_CODES = frozenset({'AUTH_SESSION_LIMIT', 'AUTH_SESSION_ISSUANCE_LIMIT'})
_API_LOGIN_FATAL_KEYWORDS = (
	'incorrect',
	'banned',
	'disabled',
	'用户名或密码错误',
	'密码错误',
	'已被封禁',
	'已禁用',
)


def _build_base_headers(
	provider_config,
	*,
	referer_path: str = '/',
	access_token: str | None = None,
	api_user: str | None = None,
) -> dict[str, str]:
	"""构造与 New API 浏览器请求一致的通用 HTTP 请求头。"""
	headers: dict[str, str] = {
		'User-Agent': DEFAULT_USER_AGENT,
		'Accept': 'application/json, text/plain, */*',
		'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
		'Accept-Encoding': 'gzip, deflate, br, zstd',
		'Cache-Control': 'no-cache, no-store',
		'Pragma': 'no-cache',
		'Referer': f'{provider_config.domain}{referer_path}',
		'Origin': provider_config.domain,
		'Connection': 'keep-alive',
		'Sec-Fetch-Dest': 'empty',
		'Sec-Fetch-Mode': 'cors',
		'Sec-Fetch-Site': 'same-origin',
	}
	if access_token:
		headers['Authorization'] = f'Bearer {access_token}'
	if api_user and (not access_token or not provider_config.uses_bearer_auth()):
		headers[provider_config.api_user_key] = api_user
	return headers


def _apply_cookies_to_client(client: httpx.Client, cookies: dict[str, str], domain: str) -> None:
	"""将 cookies 写入 httpx.Client，并为 new_api_refresh 保留 /api/user/auth 路径作用域。"""
	hostname = urlparse(domain).hostname or ''
	for name, value in cookies.items():
		if not name or value is None:
			continue
		if name == REFRESH_COOKIE_NAME and hostname:
			client.cookies.set(name, value, domain=hostname, path=REFRESH_COOKIE_PATH)
		elif hostname:
			client.cookies.set(name, value, domain=hostname, path='/')
		else:
			client.cookies.set(name, value)


def _create_httpx_client(account_name: str, *, use_proxy: bool = False) -> httpx.Client:
	"""创建同步 httpx 客户端并按 provider 配置代理。"""
	client_kwargs: dict = {'http2': True, 'timeout': 30.0}
	proxy_url = get_proxy_server(use_proxy=use_proxy)
	if proxy_url:
		client_kwargs['proxy'] = proxy_url
		if is_debug_enabled():
			print(f'[INFO] {account_name}: HTTP client proxy enabled: {proxy_url}')
		else:
			print(f'[INFO] {account_name}: HTTP client proxy enabled')
	elif use_proxy:
		print(f'[WARN] {account_name}: Provider requires proxy but CHECKIN_PROXY_URL is not set')
	return httpx.Client(**client_kwargs)


def login_with_api(
	account_name: str,
	provider_config,
	waf_cookies: dict[str, str],
	identifier: str,
	password: str,
	*,
	use_proxy: bool = False,
) -> tuple[BrowserLoginResult | None, bool]:
	"""通过 /api/user/login 接口直接登录，返回 (login_result, should_fallback_to_browser)。"""
	login_api_url = f'{provider_config.domain}{provider_config.login_api_path}'
	headers = _build_base_headers(provider_config, referer_path=provider_config.login_path)
	headers['Content-Type'] = 'application/json'

	try:
		with _create_httpx_client(account_name, use_proxy=use_proxy) as client:
			_apply_cookies_to_client(client, waf_cookies, provider_config.domain)
			response = client.post(
				login_api_url,
				headers=headers,
				json={'username': identifier, 'password': password},
				timeout=30,
			)

			try:
				payload = response.json()
			except json.JSONDecodeError:
				snippet = response.text.strip()[:120].replace('\n', ' ')
				print(
					f'[WARN] {account_name}: API login returned non-JSON response '
					f'(HTTP {response.status_code}{f" - {snippet}" if snippet else ""}), falling back to browser login'
				)
				return None, True

			if response.status_code == 200 and isinstance(payload, dict) and payload.get('success') is True:
				access_token, session_sid, user_obj = extract_auth_bundle(payload)
				if provider_config.uses_bearer_auth() and not access_token:
					print(
						f'[WARN] {account_name}: API login did not return access_token '
						f'(possible 2FA or verification challenge), falling back to browser login'
					)
					return None, True

				merged_cookies = dict(waf_cookies)
				for cookie in client.cookies.jar:
					if cookie.name and cookie.value:
						merged_cookies[cookie.name] = cookie.value

				api_user = str(user_obj['id']) if user_obj and user_obj.get('id') is not None else None
				success_msg = f'[SUCCESS] {account_name}: API login successful'
				if access_token:
					success_msg += ' (Bearer token acquired)'
				if is_debug_enabled() and api_user:
					success_msg += f', api_user={api_user}'
				print(success_msg)
				return (
					BrowserLoginResult(
						cookies=merged_cookies,
						api_user=api_user,
						access_token=access_token,
						session_sid=session_sid,
						should_logout=bool(access_token and session_sid),
					),
					False,
				)

			error_code = str(payload.get('code', '')) if isinstance(payload, dict) else ''
			error_msg = (
				str(payload.get('message') or payload.get('msg') or f'HTTP {response.status_code}')
				if isinstance(payload, dict)
				else f'HTTP {response.status_code}'
			)
			lower_msg = error_msg.lower()
			if error_code in _API_LOGIN_FATAL_CODES or any(kw in lower_msg for kw in _API_LOGIN_FATAL_KEYWORDS):
				detail = f'{error_code}: {error_msg}' if error_code else error_msg
				print(f'[FAILED] {account_name}: API login rejected - {detail}')
				return None, False

			print(
				f'[WARN] {account_name}: API login failed (HTTP {response.status_code}: {error_msg}), '
				f'falling back to browser login'
			)
			return None, True
	except Exception as e:
		print(f'[WARN] {account_name}: API login error ({str(e)[:80]}), falling back to browser login')
		return None, True


async def login_with_credentials(
	account_name: str,
	provider_config,
	provider_name: str,
	email: str,
	password: str,
) -> BrowserLoginResult | None:
	"""使用用户名/邮箱密码登录，优先支持直连登录接口并在需要时回退到浏览器登录。"""
	print(f'[PROCESSING] {account_name}: Logging in with username/email and password...')

	if provider_config.login_api_path:
		waf_cookies = await prepare_cookies(account_name, provider_config, {})
		if waf_cookies is not None:
			api_result, should_fallback = login_with_api(
				account_name,
				provider_config,
				waf_cookies,
				email,
				password,
				use_proxy=provider_config.use_proxy,
			)
			if api_result is not None:
				return api_result
			if not should_fallback:
				return None
		else:
			print(f'[WARN] {account_name}: Unable to prepare WAF cookies for API login, falling back to browser login')

	login_url = f'{provider_config.domain}{provider_config.login_path}'
	settings = load_browser_login_settings(
		account_name,
		provider_name,
		persist_profile=provider_config.persist_profile,
	)
	timeout_ms = settings.wait_timeout_ms

	debug_print(
		f'[INFO] {account_name}: Browser profile={settings.profile_dir}, '
		f'persist={settings.persist_profile}, headless={settings.headless}, '
		f'humanize={settings.humanize}, timeout={timeout_ms}ms'
	)

	print(
		f'[INFO] {account_name}: Provider proxy={"enabled" if provider_config.use_proxy else "disabled"} '
		f'({provider_name})'
	)

	try:
		context = await launch_login_context(settings, use_proxy=provider_config.use_proxy)
	except Exception as e:
		print(f'[FAILED] {account_name}: Browser launch failed: {e}')
		return None

	page = None
	captured_token: str | None = None
	captured_sid: str | None = None
	try:
		page = await context.new_page()
		await prepare_browser_page(page)

		async def on_auth_response(response) -> None:
			nonlocal captured_token, captured_sid
			if response.status != 200:
				return
			if '/api/user/login' in response.url or '/api/user/auth/refresh' in response.url:
				try:
					payload = await response.json()
				except Exception:  # nosec B110
					return
				token, sid, _ = extract_auth_bundle(payload)
				if token:
					captured_token = token
				if sid:
					captured_sid = sid
			elif '/api/user/self' in response.url:
				try:
					bearer = extract_bearer_token(response.request.headers)
					if bearer:
						captured_token = bearer
				except Exception:  # nosec B110
					pass

		page.on('response', on_auth_response)
		await navigate_login_page(
			page,
			login_url,
			timeout_ms,
			provider=provider_name,
			account_name=account_name,
		)

		if not await is_logged_in(page):
			if await has_session_cookie(page):
				print(f'[WARN] {account_name}: Stale session cookie on login page, forcing credential login')
			await save_login_screenshot(page, provider_name, account_name, 'before-email-login')
			await login_with_email_form(
				page,
				email,
				password,
				timeout_ms,
				provider=provider_name,
				account_name=account_name,
			)
		else:
			print(f'[INFO] {account_name}: Browser profile already logged in')

		console_url = f'{provider_config.domain}/console'
		user_profile, verified_token, verified_sid = await verify_browser_login_session(page, console_url, timeout_ms)
		if verified_token:
			captured_token = verified_token
		if verified_sid:
			captured_sid = verified_sid
		if not user_profile:
			cookies = await context.cookies()
			cookie_names = [c.get('name') for c in cookies if c.get('name')]
			print(f'[FAILED] {account_name}: Login failed - /api/user/self not verified')
			debug_print(f'[INFO] {account_name}: Current URL: {page.url}')
			debug_print(f'[INFO] {account_name}: Got cookies: {cookie_names}')
			await save_login_screenshot(page, provider_name, account_name, 'not-authenticated')
			await context.close()
			return None

		cookies = await context.cookies()
		all_cookies: dict[str, str] = {}
		for cookie in cookies:
			c_name = cookie.get('name')
			c_val = cookie.get('value')
			if isinstance(c_name, str) and c_name and isinstance(c_val, str) and c_val:
				all_cookies[c_name] = c_val
		api_user = str(user_profile['id']) if user_profile.get('id') is not None else None

		success_msg = f'[SUCCESS] {account_name}: Login successful, got {len(all_cookies)} cookies'
		if captured_token:
			success_msg += ' + Bearer token'
		if is_debug_enabled() and api_user:
			success_msg += f', api_user={api_user}'
		print(success_msg)
		await context.close()
		return BrowserLoginResult(
			cookies=all_cookies,
			api_user=api_user,
			access_token=captured_token,
			session_sid=captured_sid,
		)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error during login: {e}')
		if page is not None:
			await save_login_screenshot(page, provider_name, account_name, 'login-error')
		await context.close()
		return None


def refresh_access_token(client: httpx.Client, account_name: str, provider_config, headers: dict[str, str]) -> dict:
	"""使用 new_api_refresh cookie 调用 /api/user/auth/refresh 换取短期 Bearer access_token。"""
	refresh_url = f'{provider_config.domain}{provider_config.refresh_path}'
	try:
		response = client.post(refresh_url, headers=headers, timeout=30)
		if response.status_code == 200:
			payload = response.json()
			access_token, session_sid, user_obj = extract_auth_bundle(payload)
			if access_token:
				api_user = str(user_obj['id']) if user_obj and user_obj.get('id') is not None else None
				print(f'[AUTH] {account_name}: Refreshed Bearer access token via {provider_config.refresh_path}')
				return {
					'success': True,
					'access_token': access_token,
					'session_sid': session_sid,
					'api_user': api_user,
				}
			msg = payload.get('message') or payload.get('msg') or 'missing access_token in refresh response'
			return {
				'success': False,
				'error': f'Failed to refresh access token: {msg}',
				'status_code': response.status_code,
			}

		snippet = response.text.strip()[:120].replace('\n', ' ')
		detail = f' - {snippet}' if snippet else ''
		return {
			'success': False,
			'error': f'Failed to refresh access token: HTTP {response.status_code}{detail}',
			'status_code': response.status_code,
		}
	except Exception as e:
		return {
			'success': False,
			'error': f'Failed to refresh access token: {str(e)[:50]}...',
			'status_code': None,
		}


def logout_session(
	client: httpx.Client,
	account_name: str,
	provider_config,
	headers: dict[str, str],
	*,
	session_sid: str | None = None,
) -> None:
	"""撤销本次 API 登录创建的临时会话，避免累计触发 USER_SESSION_ACTIVE_LIMIT。"""
	if not provider_config.logout_path:
		return
	logout_url = f'{provider_config.domain}{provider_config.logout_path}'
	logout_headers = headers.copy()
	if session_sid:
		logout_headers['X-Auth-Session'] = session_sid
	try:
		response = client.post(logout_url, headers=logout_headers, timeout=15)
		debug_print(f'[INFO] {account_name}: Logout temporary session -> HTTP {response.status_code}')
	except Exception as e:
		debug_print(f'[WARN] {account_name}: Failed to logout temporary session: {e}')


def get_user_info(client, headers, user_info_url: str):
	"""获取用户信息"""
	try:
		response = client.get(user_info_url, headers=headers, timeout=30)

		if response.status_code == 200:
			data = response.json()
			if data.get('success'):
				user_data = data.get('data', {})
				quota = round(user_data.get('quota', 0) / 500000, 2)
				used_quota = round(user_data.get('used_quota', 0) / 500000, 2)
				return {
					'success': True,
					'quota': quota,
					'used_quota': used_quota,
					'display': f':money: Current balance: ${quota}, Used: ${used_quota}',
				}
			msg = data.get('message') or data.get('msg') or 'API returned success=false'
			return {
				'success': False,
				'error': f'Failed to get user info: {msg}',
				'status_code': response.status_code,
			}

		if response.status_code in (401, 403):
			return {
				'success': False,
				'error': f'Failed to get user info: HTTP {response.status_code} (session/cookies invalid or expired)',
				'status_code': response.status_code,
			}

		snippet = response.text.strip()[:120].replace('\n', ' ')
		detail = f' - {snippet}' if snippet else ''
		return {
			'success': False,
			'error': f'Failed to get user info: HTTP {response.status_code}{detail}',
			'status_code': response.status_code,
		}
	except Exception as e:
		return {'success': False, 'error': f'Failed to get user info: {str(e)[:50]}...', 'status_code': None}


async def prepare_cookies(account_name: str, provider_config, user_cookies: dict) -> dict | None:
	"""准备请求所需的 cookies（可能包含 WAF cookies）"""
	waf_cookies = {}

	if provider_config.needs_waf_cookies():
		login_url = f'{provider_config.domain}{provider_config.login_path}'
		waf_cookies = await get_waf_cookies_with_browser(
			account_name,
			login_url,
			provider_config.waf_cookie_names,
			use_proxy=provider_config.use_proxy,
		)
		if not waf_cookies:
			print(f'[FAILED] {account_name}: Unable to get WAF cookies')
			return None
	else:
		print(f'[INFO] {account_name}: Bypass WAF not required, using user cookies directly')

	return {**waf_cookies, **user_cookies}


def execute_check_in(client, account_name: str, provider_config, headers: dict):
	"""执行签到请求"""
	print(f'[NETWORK] {account_name}: Executing check-in')

	checkin_headers = headers.copy()
	checkin_headers.update({'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})

	sign_in_url = f'{provider_config.domain}{provider_config.sign_in_path}'
	response = client.post(sign_in_url, headers=checkin_headers, timeout=30)

	print(f'[RESPONSE] {account_name}: Response status code {response.status_code}')

	if response.status_code == 200:
		try:
			result = response.json()
			if result.get('ret') == 1 or result.get('code') == 0 or result.get('success'):
				award_detail = ''
				data = result.get('data')
				if isinstance(data, dict) and isinstance(data.get('quota_awarded'), (int, float)):
					award_usd = round(data['quota_awarded'] / 500000, 2)
					award_detail = f' (+${award_usd:.2f})'
				print(f'[SUCCESS] {account_name}: Check-in successful!{award_detail}')
				return True
			else:
				error_msg = str(result.get('msg') or result.get('message') or 'Unknown error')
				message_key = str(result.get('message_key') or '')
				combined_msg = f'{error_msg} {message_key}'.lower()
				already_checked_keywords = ['已经签到', '已签到', '重复签到', 'already checked', 'already signed']
				if any(keyword in combined_msg for keyword in already_checked_keywords):
					print(f'[SUCCESS] {account_name}: Already checked in today')
					return True
				print(f'[FAILED] {account_name}: Check-in failed - {error_msg}')
				return False
		except json.JSONDecodeError:
			if 'success' in response.text.lower():
				print(f'[SUCCESS] {account_name}: Check-in successful!')
				return True
			else:
				print(f'[FAILED] {account_name}: Check-in failed - Invalid response format')
				return False
	else:
		snippet = response.text.strip()[:150].replace('\n', ' ')
		detail = f' - {snippet}' if snippet else ''
		if response.status_code in (401, 403):
			print(
				f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code} (session invalid or expired){detail}'
			)
		elif response.status_code == 404:
			print(
				f'[FAILED] {account_name}: Check-in failed - HTTP 404 (sign-in endpoint not found; '
				f'verify sign_in_path config or the site may have changed its API){detail}'
			)
		else:
			print(f'[FAILED] {account_name}: Check-in failed - HTTP {response.status_code}{detail}')
		return False


def format_check_in_notification(detail: dict) -> str:
	"""格式化签到通知消息"""
	lines = [
		f'[CHECK-IN] {detail["name"]}',
		'  ━━━━━━━━━━━━━━━━━━━━',
		'  签到前',
		f'     余额: ${detail["before_quota"]:.2f}  |  累计消耗: ${detail["before_used"]:.2f}',
		'  签到后',
		f'     余额: ${detail["after_quota"]:.2f}  |  累计消耗: ${detail["after_used"]:.2f}',
	]

	has_reward = detail['check_in_reward'] != 0
	has_usage = detail['usage_increase'] != 0

	if has_reward or has_usage:
		lines.append('  ━━━━━━━━━━━━━━━━━━━━')

		if not has_reward and has_usage:
			lines.append('  今日已签到（期间有使用）')

		if has_reward:
			lines.append(f'  签到获得: +${detail["check_in_reward"]:.2f}')

		if has_usage:
			lines.append(f'  期间消耗: ${detail["usage_increase"]:.2f}')

		if detail['balance_change'] != 0:
			change_symbol = '+' if detail['balance_change'] > 0 else ''
			lines.append(f'  余额变化: {change_symbol}${detail["balance_change"]:.2f}')
	else:
		lines.extend(['  ━━━━━━━━━━━━━━━━━━━━', '  今日已签到，无变化'])

	return '\n'.join(lines)


@dataclass
class ResolvedAuth:
	"""某一种认证方式解析出的请求凭据。"""

	cookies: dict[str, str]
	api_user: str | None = None
	access_token: str | None = None
	session_sid: str | None = None
	should_logout: bool = False


AuthResolver = Callable[[], Awaitable[ResolvedAuth | None]]


def build_auth_methods(account: AccountConfig, account_name: str, provider_config) -> list[tuple[str, AuthResolver]]:
	"""按优先级构造该账号所有可用的认证方式，前一种失败时依次回退到下一种。

	顺序：CookieCloud 同步 Cookie -> 用户名/邮箱+密码 -> access_token -> 静态 cookies。
	"""
	methods: list[tuple[str, AuthResolver]] = []

	cloud_cookies = parse_cookies(account.cookiecloud_cookies)
	if account.cookiecloud and cloud_cookies:

		async def resolve_cookiecloud() -> ResolvedAuth | None:
			cookies = await prepare_cookies(account_name, provider_config, cloud_cookies)
			return None if cookies is None else ResolvedAuth(cookies=cookies, api_user=account.api_user)

		methods.append(('CookieCloud cookies', resolve_cookiecloud))

	if account.has_login_credentials():
		identifier = account.get_login_identifier()
		password = account.password
		assert identifier is not None and password is not None

		async def resolve_credentials() -> ResolvedAuth | None:
			login_result = await login_with_credentials(
				account_name,
				provider_config,
				account.provider,
				identifier,
				password,
			)
			if not login_result:
				return None
			return ResolvedAuth(
				cookies=login_result.cookies,
				api_user=login_result.api_user or account.api_user,
				access_token=login_result.access_token,
				session_sid=login_result.session_sid,
				should_logout=login_result.should_logout,
			)

		methods.append(('username/email + password', resolve_credentials))

	static_cookies = parse_cookies(account.cookies)
	if account.access_token:
		access_token = account.access_token

		async def resolve_access_token() -> ResolvedAuth | None:
			cookies = await prepare_cookies(account_name, provider_config, {})
			if cookies is None:
				return None
			return ResolvedAuth(cookies=cookies, api_user=account.api_user, access_token=access_token)

		methods.append(('Bearer access_token', resolve_access_token))

	if static_cookies:

		async def resolve_static_cookies() -> ResolvedAuth | None:
			cookies = await prepare_cookies(account_name, provider_config, static_cookies)
			return None if cookies is None else ResolvedAuth(cookies=cookies, api_user=account.api_user)

		label = 'new_api_refresh cookie' if REFRESH_COOKIE_NAME in static_cookies else 'session cookies'
		methods.append((label, resolve_static_cookies))

	return methods


async def check_in_account(account: AccountConfig, account_index: int, app_config: AppConfig):
	"""为单个账号执行签到操作，按优先级依次尝试所有已配置的认证方式。"""
	account_name = account.get_display_name(account_index)
	print(f'\n[PROCESSING] Starting to process {account_name}')

	provider_config = app_config.get_provider(account.provider)
	if not provider_config:
		print(f'[FAILED] {account_name}: Provider "{account.provider}" not found in configuration')
		return False, None, None

	print(f'[INFO] {account_name}: Using provider "{account.provider}" ({provider_config.domain})')

	methods = build_auth_methods(account, account_name, provider_config)
	if not methods:
		hint = ' (CookieCloud sync produced no cookies for this account)' if account.cookiecloud else ''
		print(f'[FAILED] {account_name}: No usable auth method configured{hint}')
		return False, None, None

	labels = ' -> '.join(label for label, _ in methods)
	print(f'[INFO] {account_name}: Auth methods (in order): {labels}')

	last_result: tuple[bool, dict | None, dict | None] = (False, None, None)
	total = len(methods)
	for index, (label, resolve) in enumerate(methods, start=1):
		has_next = index < total
		next_hint = ', trying next auth method' if has_next else ''
		print(f'[AUTH] {account_name}: [{index}/{total}] Using auth method -> {label}')
		try:
			auth = await resolve()
		except Exception as e:
			print(f'[WARN] {account_name}: Auth method "{label}" raised an error: {str(e)[:120]}{next_hint}')
			continue
		if auth is None or (not auth.cookies and not auth.access_token):
			print(f'[WARN] {account_name}: Auth method "{label}" could not obtain credentials{next_hint}')
			continue

		result = run_check_in_requests(
			auth.cookies,
			account,
			account_name,
			provider_config,
			api_user_override=auth.api_user,
			access_token=auth.access_token,
			session_sid=auth.session_sid,
			should_logout=auth.should_logout,
			use_proxy=provider_config.use_proxy,
		)
		if result[0]:
			if index > 1:
				print(f'[SUCCESS] {account_name}: Check-in succeeded with fallback auth method -> {label}')
			return result
		last_result = result
		print(f'[WARN] {account_name}: Check-in with auth method "{label}" failed{next_hint}')

	print(f'[FAILED] {account_name}: All {total} auth method(s) failed')
	return last_result


def run_check_in_requests(
	all_cookies: dict,
	account: AccountConfig,
	account_name: str,
	provider_config,
	*,
	api_user_override: str | None = None,
	access_token: str | None = None,
	session_sid: str | None = None,
	should_logout: bool = False,
	use_proxy: bool = False,
) -> tuple[bool, dict | None, dict | None]:
	"""执行 HTTP 签到请求（同步，避免在 async 上下文中使用阻塞 httpx）。"""
	try:
		with _create_httpx_client(account_name, use_proxy=use_proxy) as client:
			_apply_cookies_to_client(client, all_cookies, provider_config.domain)

			resolved_token = access_token
			resolved_sid = session_sid
			api_user = api_user_override or account.api_user

			headers = _build_base_headers(
				provider_config,
				referer_path='/',
				access_token=resolved_token,
				api_user=api_user,
			)

			if not resolved_token and REFRESH_COOKIE_NAME in all_cookies and provider_config.refresh_path:
				refresh_result = refresh_access_token(client, account_name, provider_config, headers)
				if not refresh_result.get('success'):
					print(f'[FAILED] {account_name}: {refresh_result.get("error", "Failed to refresh access token")}')
					return False, refresh_result, None
				resolved_token = refresh_result['access_token']
				resolved_sid = refresh_result.get('session_sid') or resolved_sid
				api_user = refresh_result.get('api_user') or api_user
				headers = _build_base_headers(
					provider_config,
					referer_path='/',
					access_token=resolved_token,
					api_user=api_user,
				)

			try:
				user_info_url = f'{provider_config.domain}{provider_config.user_info_path}'
				user_info_before = get_user_info(client, headers, user_info_url)
				if user_info_before and user_info_before.get('success'):
					print(user_info_before['display'])
				elif user_info_before:
					print(f'[FAILED] {account_name}: {user_info_before.get("error", "Unknown error")}')
					if user_info_before.get('status_code') in (401, 403):
						if provider_config.uses_bearer_auth() and not resolved_token:
							print(
								f'[FAILED] {account_name}: Provider "{provider_config.name}" requires Bearer token auth '
								f'(legacy session cookie is no longer accepted; use username/email + password login, '
								f'access_token, or sync new_api_refresh via CookieCloud)'
							)
						else:
							print(
								f'[FAILED] {account_name}: Session/token invalid or expired - skipping check-in '
								f'(re-check username/email+password login or refresh CookieCloud)'
							)
						return False, user_info_before, None

				if provider_config.needs_manual_check_in():
					success = execute_check_in(client, account_name, provider_config, headers)
					user_info_after = get_user_info(client, headers, user_info_url)
					return success, user_info_before, user_info_after

				user_info_after = get_user_info(client, headers, user_info_url)
				if user_info_after and user_info_after.get('success'):
					print(f'[INFO] {account_name}: Check-in completed automatically (triggered by user info request)')
					return True, user_info_before, user_info_after
				error = user_info_after.get('error', 'Unknown error') if user_info_after else 'Unknown error'
				print(f'[FAILED] {account_name}: Auto check-in failed - {error}')
				return False, user_info_before, user_info_after
			finally:
				if should_logout and resolved_token and provider_config.logout_path:
					logout_session(client, account_name, provider_config, headers, session_sid=resolved_sid)

	except Exception as e:
		print(f'[FAILED] {account_name}: Error occurred during check-in process - {str(e)[:50]}...')
		return False, None, None


async def main():
	"""主函数"""
	if is_debug_enabled():
		print('[INFO] DEBUG_MODE enabled')
		proxy_server = os.getenv('CHECKIN_PROXY_URL', '').strip()
		if proxy_server:
			print(f'[INFO] Proxy endpoint available: {proxy_server} (enabled per provider use_proxy)')
		else:
			print('[INFO] CHECKIN_PROXY_URL not set; providers with use_proxy=true will run without proxy')
	else:
		print('[INFO] Debug mode disabled (set DEBUG_MODE=true to enable screenshots and verbose logs)')

	print('[SYSTEM] AnyRouter.top multi-account auto check-in script started')
	print(f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

	app_config = AppConfig.load_from_env()
	print(f'[INFO] Loaded {len(app_config.providers)} provider configuration(s)')
	if is_debug_enabled():
		for provider_name, provider in sorted(app_config.providers.items()):
			print(f'[INFO] Provider "{provider_name}": use_proxy={provider.use_proxy}')

	# CookieCloud 只是认证来源之一：同步失败仅告警，账号仍可回退到账号密码 / access_token / 静态 cookies。
	cookiecloud_errors: list[str] = []
	try:
		sync_result = await sync_cookiecloud_accounts(app_config, strict=False)
		if sync_result.synced:
			print(f'[CookieCloud] Synced auth cookies for {sync_result.synced} account(s)')
		cookiecloud_errors = sync_result.errors
	except CookieCloudError as exc:
		cookiecloud_errors = [str(exc)]
	for error in cookiecloud_errors:
		print(f'[WARN] CookieCloud sync failed: {error} (continuing with other auth methods)')

	accounts = load_accounts_config()
	if not accounts:
		error_msg = '[FAILED] Unable to load account configuration, program exits'
		print(error_msg)
		if cookiecloud_errors:
			error_msg += '\n' + '\n'.join(f'[WARN] CookieCloud sync failed: {e}' for e in cookiecloud_errors)
		notify.push_message('AnyRouter Check-in Alert', error_msg, msg_type='text')
		sys.exit(1)

	print(f'[INFO] Found {len(accounts)} account configurations')

	last_balance_hash = load_balance_hash()

	success_count = 0
	total_count = len(accounts)
	notification_content = [f'[WARN] CookieCloud sync failed: {e}' for e in cookiecloud_errors]
	current_balances = {}
	account_check_in_details = {}
	need_notify = bool(cookiecloud_errors)
	balance_changed = False

	for i, account in enumerate(accounts):
		account_key = f'account_{i + 1}'
		try:
			success, user_info_before, user_info_after = await check_in_account(account, i, app_config)
			if success:
				success_count += 1

			should_notify_this_account = False

			if not success:
				should_notify_this_account = True
				need_notify = True
				account_name = account.get_display_name(i)
				print(f'[NOTIFY] {account_name} failed, will send notification')

			if user_info_after and user_info_after.get('success'):
				current_quota = user_info_after['quota']
				current_used = user_info_after['used_quota']
				current_balances[account_key] = {'quota': current_quota, 'used': current_used}

				if user_info_before and user_info_before.get('success'):
					before_quota = user_info_before['quota']
					before_used = user_info_before['used_quota']
					after_quota = user_info_after['quota']
					after_used = user_info_after['used_quota']

					total_before = before_quota + before_used
					total_after = after_quota + after_used

					check_in_reward = total_after - total_before
					usage_increase = after_used - before_used
					balance_change = after_quota - before_quota

					account_check_in_details[account_key] = {
						'name': account.get_display_name(i),
						'before_quota': before_quota,
						'before_used': before_used,
						'after_quota': after_quota,
						'after_used': after_used,
						'check_in_reward': check_in_reward,
						'usage_increase': usage_increase,
						'balance_change': balance_change,
						'success': success,
					}

			if should_notify_this_account:
				account_name = account.get_display_name(i)
				status = '[SUCCESS]' if success else '[FAIL]'
				account_result = f'{status} {account_name}'
				if user_info_after and user_info_after.get('success'):
					account_result += f'\n{user_info_after["display"]}'
				elif user_info_after:
					account_result += f'\n{user_info_after.get("error", "Unknown error")}'
				notification_content.append(account_result)

		except Exception as e:
			account_name = account.get_display_name(i)
			print(f'[FAILED] {account_name} processing exception: {e}')
			need_notify = True
			notification_content.append(f'[FAIL] {account_name} exception: {str(e)[:50]}...')

	current_balance_hash = generate_balance_hash(current_balances) if current_balances else None
	if current_balance_hash:
		if last_balance_hash is None:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] First run detected, will send notification with current balances')
		elif current_balance_hash != last_balance_hash:
			balance_changed = True
			need_notify = True
			print('[NOTIFY] Balance changes detected, will send notification')
		else:
			print('[INFO] No balance changes detected')

	if balance_changed:
		for i, account in enumerate(accounts):
			account_key = f'account_{i + 1}'
			if account_key in account_check_in_details:
				detail = account_check_in_details[account_key]
				account_name = detail['name']
				account_result = format_check_in_notification(detail)
				if not any(account_name in item for item in notification_content):
					notification_content.append(account_result)

	if current_balance_hash:
		save_balance_hash(current_balance_hash)

	if need_notify and notification_content:
		summary = [
			'[STATS] Check-in result statistics:',
			f'[SUCCESS] Success: {success_count}/{total_count}',
			f'[FAIL] Failed: {total_count - success_count}/{total_count}',
		]

		if success_count == total_count:
			summary.append('[SUCCESS] All accounts check-in successful!')
		elif success_count > 0:
			summary.append('[WARN] Some accounts check-in successful')
		else:
			summary.append('[ERROR] All accounts check-in failed')

		time_info = f'[TIME] Execution time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}'

		notify_content = '\n\n'.join([time_info, '\n'.join(notification_content), '\n'.join(summary)])
		screenshot_paths = take_pending_screenshots() if is_debug_enabled() else []
		if screenshot_paths:
			github_run_id = os.getenv('GITHUB_RUN_ID', '').strip()
			github_repo = os.getenv('GITHUB_REPOSITORY', '').strip()
			screenshot_hint = f'[SCREENSHOT] {len(screenshot_paths)} debug screenshot(s) saved'
			if github_run_id and github_repo:
				run_url = f'https://github.com/{github_repo}/actions/runs/{github_run_id}'
				screenshot_hint += f'. Download artifact `checkin-screenshots-{github_run_id}` from: {run_url}'
			else:
				screenshot_hint += ' to `checkin_screenshots/`'
			notify_content += f'\n\n{screenshot_hint}'

		print(notify_content)
		notify.push_message('AnyRouter Check-in Alert', notify_content, msg_type='text')
		print('[NOTIFY] Notification sent due to failures or balance changes')
	else:
		print('[INFO] All accounts successful and no balance changes detected, notification skipped')

	sys.exit(0 if success_count > 0 else 1)


def run_main():
	"""运行主函数的包装函数"""
	try:
		asyncio.run(main())
	except KeyboardInterrupt:
		print('\n[WARNING] Program interrupted by user')
		sys.exit(1)
	except Exception as e:
		print(f'\n[FAILED] Error occurred during program execution: {e}')
		sys.exit(1)


if __name__ == '__main__':
	run_main()
