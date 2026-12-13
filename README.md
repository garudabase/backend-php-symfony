# GarudaBase — Backend PHP (Symfony)

Enterprise-grade, security-first **PHP 8.4 + Symfony 8.2** starter template implementing GarudaBase's 5 core foundational modules, OWASP ASVS L2+ controls, ISO 27001/27701 guardrails, OpenAPI documentation, and i18n (`en`/`id`).

---

## Core Modules Implemented

1. **Auth** (`src/Module/Auth`) — Argon2id hashing, Login/Register/Logout, Email Verification, Password Reset (with session revocation), MFA (TOTP encrypted at rest via `SecretBox` XChaCha20-Poly1305), Brute-force lockout, Account Anonymization (`DELETE /api/v1/auth/me`).
2. **Role & Permission** (`src/Module/AccessControl`) — Granular `resource:action` RBAC + `PermissionVoter` + `app:seed-rbac` command.
3. **Session** (`src/Module/Session`) — PostgreSQL + Redis hybrid store, Refresh token rotation + reuse detection, active session listing & revocation, `app:purge-sessions` retention command.
4. **Middleware** (`src/Module/Middleware`) — `X-Request-Id`, `Accept-Language` (`en`/`id`), Security Headers (CSP, HSTS, X-Frame-Options), CORS (`nelmio/cors-bundle`), Rate Limiting, JWT revocation check, RFC 9457 `application/problem+json` with `error_code`, and `ProdSecretGuardSubscriber`.
5. **Logs & Observability** (`src/Module/AuditLog`, `src/Core/Observability`) — Structured JSON logs (`app`, `security`, `audit`) with PII redaction, immutable `audit_logs` table (paginated `GET /api/v1/audit-logs`), optional Sentry/GlitchTip integration (`SENTRY_DSN`).

---

## Quick Start (Development)

```bash
# 1. Start PostgreSQL 16, Redis 7, and Mailpit (Web UI: http://localhost:8025)
docker compose up -d

# 2. Generate JWT keys & run migrations + seed default RBAC
make console CMD="lexik:jwt:generate-keypair --skip-if-exists"
make console CMD="doctrine:migrations:migrate --no-interaction"
make console CMD="app:seed-rbac"

# 3. Run quality gates & tests
make cs-check
make phpstan
make test
```

## API Documentation & LLM Discovery
- **Swagger UI** (`dev`/`test` only): `/api/doc`
- **OpenAPI 3 JSON**: `/api/doc.json`
- **LLM Guide**: `/llms.txt`

## Production Deployment (FrankenPHP)
Copy `.env.prod.example` to `.env.local` (or inject via Secrets Manager / Kubernetes) and run:
```bash
docker compose -f compose.yaml -f compose.prod.yaml up -d --build
```

See [garudabase/garudabase](https://github.com/garudabase/garudabase) for full architecture and security specifications.
