#!/usr/bin/env node
// Config-as-Code contract validator and deterministic Keycloak realm/client
// drift reconciliation engine (FBX-37 / ST-003).
//
// Zero external npm dependencies so it runs identically in CI and minimal
// node:alpine operational containers.
//
// Usage:
//   node scripts/realm/drift-check.mjs [--static] [--format text|json] [--root <repo>]
//   node scripts/realm/drift-check.mjs --live-export <file.json> [--format text|json] [--out <file>]
//   node scripts/realm/drift-check.mjs --live [--realm fintechbankx] [--format text|json] [--out <file>]

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { checkRealm, loadFromRepo } from "../ci/check-realm.mjs";
import { fetchAdminToken } from "./apply-admin-permissions.mjs";
import { fetchLiveView, liveExportView, liveRealmErrors } from "./live-view.mjs";
import { renderRealm } from "./render-realm.mjs";

const KEYCLOAK_BUILTINS = new Set([
  "account",
  "account-console",
  "admin-cli",
  "broker",
  "realm-management",
  "security-admin-console",
  "admin-permissions"
]);

const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };

const CLIENT_SCALAR_FIELDS = [
  ["fullScopeAllowed", "CRITICAL"],
  ["directAccessGrantsEnabled", "CRITICAL"],
  ["implicitFlowEnabled", "CRITICAL"],
  ["publicClient", "CRITICAL"],
  ["clientAuthenticatorType", "CRITICAL"],
  ["enabled", "HIGH"],
  ["standardFlowEnabled", "HIGH"],
  ["serviceAccountsEnabled", "HIGH"]
];

const CLIENT_CRITICAL_ATTRS = [
  ["pkce.code.challenge.method", "CRITICAL"],
  ["oauth2.device.authorization.grant.enabled", "HIGH"],
  ["oidc.ciba.grant.enabled", "HIGH"],
  ["standard.token.exchange.enabled", "CRITICAL"],
  ["fbx.client-type", "CRITICAL"],
  ["fbx.tpp.token-binding", "CRITICAL"],
  ["require.pushed.authorization.requests", "HIGH"],
  ["dpop.bound.access.tokens", "CRITICAL"],
  ["client.session.idle.timeout", "MEDIUM"],
  ["client.session.max.lifespan", "MEDIUM"]
];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const URI_RE = /^https?:\/\/[^\s]+$/;

export const sha256Hex = (raw) => crypto.createHash("sha256").update(raw, "utf8").digest("hex");

function resolveRef(ref, rootSchema) {
  if (!ref.startsWith("#/")) {
    throw new Error(`Unsupported external JSON Schema $ref: ${ref}`);
  }
  const parts = ref.slice(2).split("/");
  let cur = rootSchema;
  for (const part of parts) {
    cur = cur?.[part];
    if (cur === undefined) {
      throw new Error(`Unresolved JSON Schema $ref: ${ref}`);
    }
  }
  return cur;
}

function matchesType(value, expectedType) {
  if (expectedType === "null") return value === null;
  if (expectedType === "array") return Array.isArray(value);
  if (expectedType === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
  if (expectedType === "integer") return typeof value === "number" && Number.isInteger(value);
  if (expectedType === "number") return typeof value === "number" && Number.isFinite(value);
  return typeof value === expectedType;
}

export function validateJsonSchema(value, schema, rootSchema = schema, pointer = "$") {
  const errors = [];
  const active = schema.$ref ? resolveRef(schema.$ref, rootSchema) : schema;

  if (active.const !== undefined && value !== active.const) {
    errors.push(`${pointer}: expected const ${JSON.stringify(active.const)}, got ${JSON.stringify(value)}`);
    return errors;
  }

  if (active.enum && !active.enum.includes(value)) {
    errors.push(`${pointer}: expected one of ${JSON.stringify(active.enum)}, got ${JSON.stringify(value)}`);
    return errors;
  }

  if (active.type !== undefined) {
    const allowed = Array.isArray(active.type) ? active.type : [active.type];
    if (!allowed.some((t) => matchesType(value, t))) {
      errors.push(`${pointer}: expected type ${allowed.join("|")}, got ${value === null ? "null" : Array.isArray(value) ? "array" : typeof value}`);
      return errors;
    }
  }

  if (typeof value === "string") {
    if (active.minLength !== undefined && value.length < active.minLength) {
      errors.push(`${pointer}: string shorter than minLength ${active.minLength}`);
    }
    if (active.maxLength !== undefined && value.length > active.maxLength) {
      errors.push(`${pointer}: string longer than maxLength ${active.maxLength}`);
    }
    if (active.pattern !== undefined && !(new RegExp(active.pattern)).test(value)) {
      errors.push(`${pointer}: string ${JSON.stringify(value)} does not match pattern ${active.pattern}`);
    }
    if (active.format === "uuid" && !UUID_RE.test(value)) {
      errors.push(`${pointer}: invalid uuid format`);
    } else if (active.format === "date-time" && !DATE_TIME_RE.test(value)) {
      errors.push(`${pointer}: invalid date-time format`);
    } else if (active.format === "uri" && !URI_RE.test(value)) {
      errors.push(`${pointer}: invalid uri format`);
    }
  }

  if (typeof value === "number") {
    if (active.minimum !== undefined && value < active.minimum) {
      errors.push(`${pointer}: ${value} < minimum ${active.minimum}`);
    }
    if (active.maximum !== undefined && value > active.maximum) {
      errors.push(`${pointer}: ${value} > maximum ${active.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (active.minItems !== undefined && value.length < active.minItems) {
      errors.push(`${pointer}: array length ${value.length} < minItems ${active.minItems}`);
    }
    if (active.uniqueItems) {
      const seen = new Set();
      for (let i = 0; i < value.length; i++) {
        const key = JSON.stringify(value[i]);
        if (seen.has(key)) {
          errors.push(`${pointer}: duplicate item at index ${i}`);
          break;
        }
        seen.add(key);
      }
    }
    if (active.items) {
      for (let i = 0; i < value.length; i++) {
        errors.push(...validateJsonSchema(value[i], active.items, rootSchema, `${pointer}[${i}]`));
      }
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const req of active.required || []) {
      if (!Object.prototype.hasOwnProperty.call(value, req) || value[req] === undefined) {
        errors.push(`${pointer}: missing required property ${req}`);
      }
    }
    const props = active.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (Object.prototype.hasOwnProperty.call(props, k)) {
        errors.push(...validateJsonSchema(v, props[k], rootSchema, `${pointer}.${k}`));
      } else if (active.additionalProperties === false) {
        errors.push(`${pointer}: unexpected property ${k}`);
      } else if (active.additionalProperties && typeof active.additionalProperties === "object") {
        errors.push(...validateJsonSchema(v, active.additionalProperties, rootSchema, `${pointer}.${k}`));
      }
    }
  }

  return errors.sort();
}

function makeFinding({ severity, category, resourceType, resourceId, field, expected, actual, remediation }) {
  const idSeed = `${category}|${resourceType}|${resourceId}|${field}|${expected}|${actual}`;
  return {
    id: `DRIFT-${sha256Hex(idSeed).slice(0, 12).toUpperCase()}`,
    severity,
    category,
    resourceType,
    resourceId,
    field,
    expected: String(expected),
    actual: String(actual),
    remediation
  };
}

function categorizeStaticError(msg) {
  if (msg.includes("placeholder") || msg.includes("ExternalSecret")) {
    return { severity: "CRITICAL", category: "SCHEMA", resourceType: "registry", resourceId: "realm-import" };
  }
  if (msg.includes("admin permission") || msg.includes("realm-management")) {
    return { severity: "CRITICAL", category: "ADMIN_PERMISSIONS", resourceType: "client", resourceId: "admin-permissions" };
  }
  if (msg.includes("open-finance-tpp") || msg.includes("fbx_client_type") || msg.includes("DCR")) {
    return { severity: "CRITICAL", category: "TPP_POLICY", resourceType: "client", resourceId: "open-finance-tpp" };
  }
  if (msg.includes("flow") || msg.includes("staff") || msg.includes("LDAP")) {
    return { severity: "CRITICAL", category: "STAFF_FLOW", resourceType: "flow", resourceId: "fbx-staff-browser" };
  }
  if (msg.includes("audience") || msg.includes("mapper") || msg.includes("aud-")) {
    return { severity: "CRITICAL", category: "AUDIENCE_POLICY", resourceType: "client", resourceId: "audiences" };
  }
  return { severity: "HIGH", category: "REALM_SECURITY", resourceType: "realm", resourceId: "fintechbankx" };
}

export function validateConfigAsCode({ root }) {
  const readRaw = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
  const readJson = (rel) => JSON.parse(readRaw(rel));

  const registryRaw = readRaw("realm/service-clients.json");
  const tppRaw = readRaw("realm/tpp-clients.json");
  const adminPermsRaw = readRaw("realm/admin-permissions.json");
  const committedRealmRaw = readRaw("realm/fintechbankx-realm.json");

  const registry = JSON.parse(registryRaw);
  const tppSpec = JSON.parse(tppRaw);
  const adminPermissions = JSON.parse(adminPermsRaw);

  const serviceSchema = readJson("docs/contracts/schemas/service-clients.schema.json");
  const tppSchema = readJson("docs/contracts/schemas/tpp-clients.schema.json");
  const adminPermsSchema = readJson("docs/contracts/schemas/admin-permissions.schema.json");

  const findings = [];
  const schemaChecks = [
    ["service-clients.json", registry, serviceSchema],
    ["tpp-clients.json", tppSpec, tppSchema],
    ["admin-permissions.json", adminPermissions, adminPermsSchema]
  ];
  for (const [fileLabel, data, schema] of schemaChecks) {
    for (const err of validateJsonSchema(data, schema)) {
      findings.push(makeFinding({
        severity: "CRITICAL",
        category: "SCHEMA",
        resourceType: "schema",
        resourceId: fileLabel,
        field: err.split(":")[0],
        expected: "valid against JSON Schema",
        actual: err,
        remediation: `Fix ${fileLabel} to conform to docs/contracts/schemas/${fileLabel.replace(".json", ".schema.json")}`
      }));
    }
  }

  const desiredRealm = renderRealm(registry);
  const renderedText = JSON.stringify(desiredRealm, null, 2) + "\n";
  const renderInSync = committedRealmRaw === renderedText;
  if (!renderInSync) {
    findings.push(makeFinding({
      severity: "CRITICAL",
      category: "RENDER_DRIFT",
      resourceType: "realm",
      resourceId: "realm/fintechbankx-realm.json",
      field: "renderedDigestSha256",
      expected: sha256Hex(renderedText),
      actual: sha256Hex(committedRealmRaw),
      remediation: "Run node scripts/realm/render-realm.mjs and commit updated realm/fintechbankx-realm.json"
    }));
  }

  const staticInput = loadFromRepo(root);
  for (const err of checkRealm(staticInput)) {
    const meta = categorizeStaticError(err);
    findings.push(makeFinding({
      ...meta,
      field: "staticContract",
      expected: "compliant",
      actual: err,
      remediation: "Fix config-as-code violation and re-run node scripts/ci/check-realm.mjs"
    }));
  }

  return {
    desiredState: {
      registrySha256: sha256Hex(registryRaw),
      renderedRealmSha256: sha256Hex(committedRealmRaw),
      adminPermissionsSha256: sha256Hex(adminPermsRaw),
      tppClientsSha256: sha256Hex(tppRaw),
      renderInSync,
      managedClientCount: desiredRealm.clients.length,
      serviceClientCount: registry.clients.length
    },
    findings,
    registry,
    desiredRealm,
    tppSpec,
    adminPermissions
  };
}

const sortedUnique = (arr) => [...new Set(arr || [])].sort();
const hasPlaceholder = (list) => (list || []).some((v) => /\$\(env:[A-Z0-9_]+\)/.test(String(v)));

export function reconcileRealmBaseline({
  desiredRealm,
  actualView,
  registry,
  tppSpec = { tpps: [] },
  ignoreEnvPlaceholders = true
}) {
  const findings = [];

  // 1. Existing live policy checks (audiences, stock mappers, UMA, TPP rules, staff sign-in flows).
  for (const err of liveRealmErrors(actualView, registry)) {
    const meta = categorizeStaticError(err);
    findings.push(makeFinding({
      ...meta,
      field: "livePolicy",
      expected: "compliant",
      actual: err,
      remediation: "Re-sync Keycloak via keycloak-realm-import Job and onboard-tpp.mjs --verify-live"
    }));
  }

  // 2. Realm baseline security properties (for properties present in actualView).
  const realmBaselineKeys = [
    ["bruteForceProtected", "CRITICAL"],
    ["failureFactor", "HIGH"],
    ["passwordPolicy", "CRITICAL"],
    ["eventsEnabled", "HIGH"],
    ["adminEventsEnabled", "HIGH"],
    ["accessTokenLifespan", "HIGH"],
    ["sslRequired", "CRITICAL"],
    ["offlineSessionMaxLifespanEnabled", "HIGH"],
    ["offlineSessionIdleTimeout", "MEDIUM"],
    ["offlineSessionMaxLifespan", "MEDIUM"],
    ["adminPermissionsEnabled", "CRITICAL"],
    ["registrationAllowed", "CRITICAL"],
    ["editUsernameAllowed", "HIGH"],
    ["resetCredentialsFlow", "CRITICAL"]
  ];
  for (const [key, severity] of realmBaselineKeys) {
    if (actualView[key] === undefined || desiredRealm[key] === undefined) continue;
    if (actualView[key] !== desiredRealm[key]) {
      findings.push(makeFinding({
        severity,
        category: key === "resetCredentialsFlow" ? "STAFF_FLOW" : "REALM_SECURITY",
        resourceType: "realm",
        resourceId: desiredRealm.realm,
        field: key,
        expected: JSON.stringify(desiredRealm[key]),
        actual: JSON.stringify(actualView[key]),
        remediation: `Restore realm.${key}=${JSON.stringify(desiredRealm[key])} via keycloak-config-cli realm import`
      }));
    }
  }

  // 3. Client inventory reconciliation: missing desired clients + unmanaged extra clients.
  const desiredClients = new Map((desiredRealm.clients || []).map((c) => [c.clientId, c]));
  const actualClients = new Map((actualView.clients || []).map((c) => [c.clientId, c]));
  const tppIds = new Set((tppSpec?.tpps || []).map((t) => t.clientId));

  for (const [clientId, expectedClient] of desiredClients.entries()) {
    const actualClient = actualClients.get(clientId);
    if (!actualClient) {
      findings.push(makeFinding({
        severity: expectedClient.publicClient ? "HIGH" : "CRITICAL",
        category: "CLIENT_INVENTORY",
        resourceType: "client",
        resourceId: clientId,
        field: "presence",
        expected: "present",
        actual: "missing",
        remediation: `Re-run keycloak-config-cli realm import to provision missing client ${clientId}`
      }));
      continue;
    }

    for (const [field, severity] of CLIENT_SCALAR_FIELDS) {
      if (expectedClient[field] === undefined || actualClient[field] === undefined) continue;
      if (actualClient[field] !== expectedClient[field]) {
        findings.push(makeFinding({
          severity,
          category: "CLIENT_CONFIG",
          resourceType: "client",
          resourceId: clientId,
          field,
          expected: JSON.stringify(expectedClient[field]),
          actual: JSON.stringify(actualClient[field]),
          remediation: `Restore ${clientId}.${field}=${JSON.stringify(expectedClient[field])} from realm/fintechbankx-realm.json`
        }));
      }
    }

    for (const scopeField of ["defaultClientScopes", "optionalClientScopes"]) {
      if (!Array.isArray(actualClient[scopeField])) continue;
      const exp = sortedUnique(expectedClient[scopeField]);
      const act = sortedUnique(actualClient[scopeField]);
      if (JSON.stringify(exp) !== JSON.stringify(act)) {
        findings.push(makeFinding({
          severity: "HIGH",
          category: "CLIENT_CONFIG",
          resourceType: "client",
          resourceId: clientId,
          field: scopeField,
          expected: JSON.stringify(exp),
          actual: JSON.stringify(act),
          remediation: `Reconcile ${clientId}.${scopeField} to match rendered realm-as-code`
        }));
      }
    }

    for (const uriField of ["redirectUris", "webOrigins"]) {
      if (!Array.isArray(actualClient[uriField]) || !Array.isArray(expectedClient[uriField])) continue;
      if (ignoreEnvPlaceholders && hasPlaceholder(expectedClient[uriField])) continue;
      const exp = sortedUnique(expectedClient[uriField]);
      const act = sortedUnique(actualClient[uriField]);
      if (JSON.stringify(exp) !== JSON.stringify(act)) {
        findings.push(makeFinding({
          severity: "HIGH",
          category: "CLIENT_CONFIG",
          resourceType: "client",
          resourceId: clientId,
          field: uriField,
          expected: JSON.stringify(exp),
          actual: JSON.stringify(act),
          remediation: `Restore ${clientId}.${uriField} to match realm-as-code`
        }));
      }
    }

    if (expectedClient.authenticationFlowBindingOverrides) {
      const expFlow = JSON.stringify(expectedClient.authenticationFlowBindingOverrides);
      const actFlow = JSON.stringify(actualClient.authenticationFlowBindingOverrides || {});
      if (expFlow !== actFlow) {
        findings.push(makeFinding({
          severity: "CRITICAL",
          category: "STAFF_FLOW",
          resourceType: "client",
          resourceId: clientId,
          field: "authenticationFlowBindingOverrides",
          expected: expFlow,
          actual: actFlow,
          remediation: `Restore ${clientId}.authenticationFlowBindingOverrides`
        }));
      }
    }

    const expAttrs = expectedClient.attributes || {};
    const actAttrs = actualClient.attributes || {};
    for (const [attr, severity] of CLIENT_CRITICAL_ATTRS) {
      if (expAttrs[attr] === undefined) continue;
      if (actAttrs[attr] !== expAttrs[attr]) {
        findings.push(makeFinding({
          severity,
          category: "CLIENT_CONFIG",
          resourceType: "client",
          resourceId: clientId,
          field: `attributes.${attr}`,
          expected: JSON.stringify(expAttrs[attr]),
          actual: JSON.stringify(actAttrs[attr] ?? null),
          remediation: `Restore attribute ${attr} on client ${clientId}`
        }));
      }
    }
  }

  for (const clientId of actualClients.keys()) {
    if (!desiredClients.has(clientId) && !KEYCLOAK_BUILTINS.has(clientId) && !tppIds.has(clientId)) {
      findings.push(makeFinding({
        severity: "HIGH",
        category: "CLIENT_INVENTORY",
        resourceType: "client",
        resourceId: clientId,
        field: "presence",
        expected: "absent or declared in realm/service-clients.json or realm/tpp-clients.json",
        actual: "unmanaged client present in realm",
        remediation: `Remove unmanaged client ${clientId} or register it in Git config-as-code`
      }));
    }
  }

  return findings;
}

function finalizeReport({ root, realm, sourceMode, desiredState, rawFindings, now }) {
  const deduped = new Map();
  for (const f of rawFindings) deduped.set(f.id, f);
  const findings = [...deduped.values()].sort((a, b) => (
    (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9)
    || a.category.localeCompare(b.category)
    || a.resourceId.localeCompare(b.resourceId)
    || a.field.localeCompare(b.field)
  ));

  const summary = {
    totalFindings: findings.length,
    critical: findings.filter((f) => f.severity === "CRITICAL").length,
    high: findings.filter((f) => f.severity === "HIGH").length,
    medium: findings.filter((f) => f.severity === "MEDIUM").length,
    missingClients: findings.filter((f) => f.category === "CLIENT_INVENTORY" && f.actual === "missing").length,
    unmanagedClients: findings.filter((f) => f.category === "CLIENT_INVENTORY" && f.actual !== "missing").length
  };

  const report = {
    schemaVersion: "1.0.0",
    realm,
    sourceMode,
    checkedAt: now,
    status: findings.length === 0 ? "IN_SYNC" : "DRIFT_DETECTED",
    desiredState,
    summary,
    findings
  };

  const reportSchema = JSON.parse(fs.readFileSync(path.join(root, "docs/contracts/schemas/drift-report.schema.json"), "utf8"));
  const schemaErrors = validateJsonSchema(report, reportSchema);
  if (schemaErrors.length > 0) {
    throw new Error(`Internal drift report schema mismatch: ${schemaErrors.join("; ")}`);
  }

  return { report, exitCode: findings.length === 0 ? 0 : 1 };
}

export async function runDriftCheck({
  root,
  sourceMode = "static",
  liveViewInput = null,
  fetch = globalThis.fetch,
  env = process.env,
  realmName = "fintechbankx",
  ignoreEnvPlaceholders = true,
  now = new Date().toISOString()
}) {
  if (!["static", "live-export", "live-admin"].includes(sourceMode)) {
    throw new Error(`Unsupported sourceMode: ${sourceMode}`);
  }
  const base = validateConfigAsCode({ root });
  const findings = [...base.findings];

  if (sourceMode === "live-export") {
    const view = liveExportView(liveViewInput);
    findings.push(...reconcileRealmBaseline({
      desiredRealm: base.desiredRealm,
      actualView: view,
      registry: base.registry,
      tppSpec: base.tppSpec,
      ignoreEnvPlaceholders
    }));
  } else if (sourceMode === "live-admin") {
    let view = liveViewInput;
    if (!view) {
      const token = await fetchAdminToken({ fetch, env });
      view = await fetchLiveView({ fetch, baseUrl: env.KEYCLOAK_URL, token, realm: realmName, registry: base.registry });
    }
    findings.push(...reconcileRealmBaseline({
      desiredRealm: base.desiredRealm,
      actualView: view,
      registry: base.registry,
      tppSpec: base.tppSpec,
      ignoreEnvPlaceholders
    }));
  }

  return finalizeReport({
    root,
    realm: realmName,
    sourceMode,
    desiredState: base.desiredState,
    rawFindings: findings,
    now
  });
}

const isMain = process.argv[1] && fs.realpathSync(path.resolve(process.argv[1])) === fs.realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  const arg = (name) => {
    const idx = process.argv.indexOf(name);
    return idx > 0 ? process.argv[idx + 1] : undefined;
  };
  const root = arg("--root") || path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
  const format = arg("--format") || "text";
  const outPath = arg("--out");
  const realmName = arg("--realm") || "fintechbankx";
  const ignoreEnvPlaceholders = !process.argv.includes("--strict-env-urls");

  try {
    let sourceMode = "static";
    let liveViewInput = null;
    if (arg("--live-export")) {
      sourceMode = "live-export";
      liveViewInput = JSON.parse(fs.readFileSync(arg("--live-export"), "utf8"));
    } else if (process.argv.includes("--live")) {
      sourceMode = "live-admin";
    }

    const { report, exitCode } = await runDriftCheck({
      root,
      sourceMode,
      liveViewInput,
      realmName,
      ignoreEnvPlaceholders
    });

    if (outPath) {
      fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
    }

    if (format === "json") {
      console.log(JSON.stringify(report, null, 2));
    } else if (report.status === "IN_SYNC") {
      console.log(`drift-check (${sourceMode}): IN_SYNC (${report.desiredState.managedClientCount} clients, ${report.desiredState.serviceClientCount} service clients, sha256=${report.desiredState.renderedRealmSha256.slice(0, 12)})`);
    } else {
      for (const f of report.findings) {
        console.error(`drift-check [${f.severity}] ${f.category} ${f.resourceType}/${f.resourceId}.${f.field}: expected=${f.expected} actual=${f.actual}`);
      }
      console.error(`drift-check (${sourceMode}): DRIFT_DETECTED (${report.summary.totalFindings} finding(s): CRITICAL=${report.summary.critical}, HIGH=${report.summary.high}, MEDIUM=${report.summary.medium})`);
    }
    process.exit(exitCode);
  } catch (err) {
    console.error(`drift-check: FAILED: ${err.message}`);
    process.exit(1);
  }
}
