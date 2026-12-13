# GarudaBase — Backend PHP (Symfony)

Enterprise-grade, security-first PHP 8.4 + Symfony 8.2 starter template implementing GarudaBase's 5 core foundational modules:

1. **Auth** (`src/Module/Auth`) — Argon2id hashing, Login/Logout, MFA (TOTP), Brute-force lockout.
2. **Role & Permission** (`src/Module/AccessControl`) — Granular `resource:action` RBAC + Symfony Voters.
3. **Session** (`src/Module/Session`) — Redis-backed session store, Refresh token rotation + reuse detection, active session revocation.
4. **Middleware** (`src/Module/Middleware`) — Correlation ID, Security Headers, CORS, Rate Limiting, JWT session revocation check, RFC 9457 Problem Details.
5. **Logs** (`src/Module/AuditLog`) — Structured JSON logs (`app`, `security`, `audit`) with PII redaction.

---

## Quick Start

```bash
# 1. Start PostgreSQL & Redis
docker compose up -d

# 2. Run static analysis & tests
make phpstan
make test
```

See the umbrella repository [garudabase/garudabase](https://github.com/garudabase/garudabase) for full architecture and security specifications.
