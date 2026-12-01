#!/usr/bin/env python3
"""Sync CookieCloud without running check-in or starting a browser."""

import argparse
import asyncio
import os
import sys
from pathlib import Path

from dotenv import load_dotenv, set_key

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.config import AppConfig
from utils.cookiecloud import CookieCloudError, sync_cookiecloud_accounts


def main() -> int:
	parser = argparse.ArgumentParser(description='Sync CookieCloud sessions into ANYROUTER_ACCOUNTS')
	parser.add_argument('--env-file', default='.dev.env', help='Input dotenv file (default: .dev.env)')
	parser.add_argument('--write-env', help='Write updated ANYROUTER_ACCOUNTS into this dotenv file')
	args = parser.parse_args()
	load_dotenv(args.env_file)
	try:
		count = asyncio.run(sync_cookiecloud_accounts(AppConfig.load_from_env())).synced
		if not count:
			print('[CookieCloud] No accounts selected for sync; check environment configuration')
			return 1
		if args.write_env:
			set_key(args.write_env, 'ANYROUTER_ACCOUNTS', os.environ['ANYROUTER_ACCOUNTS'])
			print(f'[CookieCloud] Updated {count} account(s), saved ANYROUTER_ACCOUNTS to {args.write_env}')
		else:
			print(f'[CookieCloud] Updated {count} account(s) in the process environment')
		return 0
	except (CookieCloudError, OSError) as exc:
		print(f'[FAILED] CookieCloud sync failed: {exc}')
		return 1


if __name__ == '__main__':
	sys.exit(main())
