#!/usr/bin/env python3
"""Print a new bearer token ONCE plus its SHA-256 for GROK_MCP_TOKEN_SHA256 in .env."""
import hashlib
import secrets

token = "gmcp_" + secrets.token_urlsafe(32)          # 32 random bytes
print("=" * 64)
print("TOKEN (give to the bot owner via a secure secret form ONLY; not stored anywhere):")
print(token)
print()
print("Put this in .env (comma-separate TWO hashes while rotating):")
print("GROK_MCP_TOKEN_SHA256=" + hashlib.sha256(token.encode()).hexdigest())
print("=" * 64)
