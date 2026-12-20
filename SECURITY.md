# Security Policy — `btwidea_mcp_server`

## Security Guarantees

- **Fail-closed defaults**: The `/mcp` endpoint starts disabled (`btwidea_mcp_server.enabled = False`), native Odoo API keys are rejected (`allow_odoo_apikeys = False`), and the starter policy has zero allowlisted models.
- **No `sudo()` on business data**: `OdooMCPBackend` refuses to construct with `env.su == True`. Minimal elevated access is used solely inside the auth boundary to verify hashed tokens, read global config parameters, and write operational request logs.
- **No arbitrary code/RPC execution**: There is no `execute_kw`, `eval`, SQL, or arbitrary method tool in the open-source core.
- **Token hygiene**: Scoped `btwmcp_` tokens are generated with `secrets.token_urlsafe(32)`, stored only as SHA-256 hex digests, and verified using `hmac.compare_digest`.
- **Hard-denied control plane**: Credential, auth, config, automation, and MCP configuration models cannot be added to any policy.
- **Sensitive field blocking**: Fields such as `password`, `totp_secret`, `api_key`, `access_token`, `*_secret`, `*_token`, and dotted relational traversals to them are blocked in reads, writes, `describe_model`, `order`, `groupby`, and domain filters.
- **DNS rebinding protection**: Browser `Origin` headers outside the explicit allowlist (or non-loopback when blank) are rejected with HTTP `403`.

## Reporting Vulnerabilities

Please report security issues privately to `support@btwidea.com` before opening a public issue. Include reproduction steps and affected version.
