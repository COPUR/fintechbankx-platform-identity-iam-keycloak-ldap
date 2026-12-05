# Realm Config-as-Code Schemas & Drift Checks (`FBX-37` / `ST-003`)

This specification documents the API-first contract artifacts and deterministic drift-reconciliation workflow for Keycloak realm `fintechbankx`.

## Contracts & Schemas

| Artifact | Purpose |
|---|---|
| `api-manifest.yaml` | Registers the bounded-context OpenAPI `3.1.0` specification and JSON Schema `2020-12` contracts. |
| `docs/contracts/openapi/identity-drift-control-v1.yaml` | OpenAPI `3.1.0` contract for reading config-as-code desired-state digests and executing drift evaluations (`Bearer`/`DPoP` + RFC 9457 `ProblemDetails`). |
| `docs/contracts/schemas/service-clients.schema.json` | JSON Schema `2020-12` for `realm/service-clients.json` (client IDs, service slugs, audience provenance). |
| `docs/contracts/schemas/tpp-clients.schema.json` | JSON Schema `2020-12` for `realm/tpp-clients.json` (`of-tpp-*`, `https://` redirect URIs, `jwks`/`jwksUri`, `status`). |
| `docs/contracts/schemas/admin-permissions.schema.json` | JSON Schema `2020-12` for `realm/admin-permissions.json` (FGAP v2 `Groups` scopes & positive client policies). |
| `docs/contracts/schemas/drift-report.schema.json` | Canonical machine-readable output schema for `scripts/realm/drift-check.mjs` (`IN_SYNC` / `DRIFT_DETECTED`). |

## Reconciliation Engine (`scripts/realm/drift-check.mjs`)

1. **Static Contract Mode (`--static`):**
   - Validates `realm/service-clients.json`, `realm/tpp-clients.json`, and `realm/admin-permissions.json` against their JSON Schemas.
   - Verifies `scripts/realm/render-realm.mjs` output matches `realm/fintechbankx-realm.json` bit-for-bit (`SHA-256` digest parity).
   - Runs `scripts/ci/check-realm.mjs` rules and maps violations to typed `DriftFinding` entries.
2. **Live / Export Drift Mode (`--live-export <file>` or `--live`):**
   - Evaluates live policy guarantees (`scripts/realm/live-view.mjs` + `liveRealmErrors`).
   - Reconciles realm security baseline (`bruteForceProtected`, `failureFactor`, `passwordPolicy`, `eventsEnabled`, `adminEventsEnabled`, `accessTokenLifespan`, `sslRequired`, `offlineSession*`, `adminPermissionsEnabled`, `registrationAllowed`, `editUsernameAllowed`, `resetCredentialsFlow`).
   - Detects missing managed clients, unmanaged/out-of-band clients, and per-client configuration drift (grant flags, `fullScopeAllowed`, scopes, redirect URIs/web origins, `authenticationFlowBindingOverrides`, and critical security attributes such as `pkce.code.challenge.method`).

## Local Verification Commands

```bash
node scripts/realm/drift-check.mjs --static
node scripts/realm/drift-check.mjs --static --format json
npm run test:coverage
```
