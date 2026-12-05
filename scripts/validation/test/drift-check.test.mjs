import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  reconcileRealmBaseline,
  runDriftCheck,
  sha256Hex,
  validateConfigAsCode,
  validateJsonSchema
} from "../../realm/drift-check.mjs";
import { renderRealm } from "../../realm/render-realm.mjs";
import {
  STAFF_BROWSER_FLOW,
  STAFF_RESET_FLOW,
  STAFF_ROLES,
  staffSignInFlows
} from "../../realm/service-client-rules.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(root, rel), "utf8"));

function buildCompliantPartialExport() {
  const registry = readJson("realm/service-clients.json");
  const realm = renderRealm(registry);
  const { authenticatorConfig, authenticationFlows } = staffSignInFlows(STAFF_ROLES);
  return {
    realm: realm.realm,
    enabled: realm.enabled,
    bruteForceProtected: realm.bruteForceProtected,
    failureFactor: realm.failureFactor,
    passwordPolicy: realm.passwordPolicy,
    eventsEnabled: realm.eventsEnabled,
    adminEventsEnabled: realm.adminEventsEnabled,
    accessTokenLifespan: realm.accessTokenLifespan,
    sslRequired: realm.sslRequired,
    offlineSessionMaxLifespanEnabled: realm.offlineSessionMaxLifespanEnabled,
    offlineSessionIdleTimeout: realm.offlineSessionIdleTimeout,
    offlineSessionMaxLifespan: realm.offlineSessionMaxLifespan,
    adminPermissionsEnabled: realm.adminPermissionsEnabled,
    registrationAllowed: realm.registrationAllowed,
    editUsernameAllowed: realm.editUsernameAllowed,
    resetCredentialsFlow: STAFF_RESET_FLOW,
    defaultRole: { name: "default-roles-fintechbankx" },
    roles: {
      realm: realm.roles.realm.map((r, i) => ({
        id: `role-${i}`,
        name: r.name,
        composite: false,
        clientRole: false
      })),
      client: {}
    },
    clients: realm.clients.map((c, i) => ({
      ...c,
      id: `client-uuid-${i}`
    })),
    clientScopes: [
      ...realm.clientScopes.map((s, i) => ({ ...s, id: `scope-${i}` })),
      { id: "scope-roles", name: "roles", protocol: "openid-connect", protocolMappers: [] }
    ],
    defaultDefaultClientScopes: realm.defaultDefaultClientScopes,
    defaultOptionalClientScopes: [],
    authenticationFlows: [
      { id: "flow-browser", alias: "browser", topLevel: true, authenticationExecutions: [] },
      ...authenticationFlows.map((f, i) => ({ ...f, id: `flow-staff-${i}` }))
    ],
    authenticatorConfig,
    identityProviders: [],
    scopeMappings: realm.scopeMappings,
    clientScopeMappings: {}
  };
}

function makeTempRepoCopy() {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "fbx37-drift-"));
  for (const rel of [
    "realm/service-clients.json",
    "realm/tpp-clients.json",
    "realm/admin-permissions.json",
    "realm/fintechbankx-realm.json",
    "deploy/kustomize/base/realm-import/env.yaml",
    "deploy/kustomize/base/realm-import/externalsecret.yaml",
    "docs/contracts/schemas/service-clients.schema.json",
    "docs/contracts/schemas/tpp-clients.schema.json",
    "docs/contracts/schemas/admin-permissions.schema.json",
    "docs/contracts/schemas/drift-report.schema.json"
  ]) {
    const dest = path.join(dir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(root, rel), dest);
  }
  return dir;
}

test("validateJsonSchema validates types, refs, formats, enums, bounds, patterns, and additionalProperties", () => {
  const schema = {
    type: "object",
    additionalProperties: false,
    required: ["id", "count", "tags", "status", "meta"],
    properties: {
      id: { type: "string", format: "uuid", minLength: 36, maxLength: 36 },
      count: { type: "integer", minimum: 1, maximum: 10 },
      tags: { type: "array", minItems: 1, uniqueItems: true, items: { type: "string", pattern: "^[a-z]+$" } },
      status: { type: "string", enum: ["IN_SYNC", "DRIFT_DETECTED"] },
      meta: { $ref: "#/$defs/Meta" }
    },
    $defs: {
      Meta: {
        type: "object",
        additionalProperties: false,
        required: ["version", "url", "when"],
        properties: {
          version: { type: "string", const: "1.0.0" },
          url: { type: "string", format: "uri" },
          when: { type: "string", format: "date-time" },
          note: { type: ["string", "null"] }
        }
      }
    }
  };

  assert.deepEqual(validateJsonSchema({
    id: "11111111-1111-4111-8111-111111111111",
    count: 2,
    tags: ["alpha", "beta"],
    status: "IN_SYNC",
    meta: { version: "1.0.0", url: "https://identity.fintechbankx.example", when: "2026-12-05T12:00:00Z", note: null }
  }, schema), []);

  const bad = validateJsonSchema({
    id: "not-a-uuid",
    count: 0,
    tags: ["BAD", "BAD"],
    status: "UNKNOWN",
    extraField: true,
    meta: { version: "2.0.0", url: "ftp://bad", when: "today", note: 123 }
  }, schema);
  assert.ok(bad.some((e) => e.includes("invalid uuid format")));
  assert.ok(bad.some((e) => e.includes("< minimum 1")));
  assert.ok(bad.some((e) => e.includes("duplicate item")));
  assert.ok(bad.some((e) => e.includes("pattern")));
  assert.ok(bad.some((e) => e.includes("expected one of")));
  assert.ok(bad.some((e) => e.includes("unexpected property extraField")));
  assert.ok(bad.some((e) => e.includes("expected const")));
});

test("validateConfigAsCode detects render drift, schema violations, and static contract errors", () => {
  const clean = validateConfigAsCode({ root });
  assert.equal(clean.desiredState.renderInSync, true);
  assert.deepEqual(clean.findings, []);
  assert.equal(clean.desiredState.registrySha256.length, 64);

  const tmp = makeTempRepoCopy();
  try {
    // Break schema + render sync + static policy
    const registryPath = path.join(tmp, "realm/service-clients.json");
    const reg = JSON.parse(fs.readFileSync(registryPath, "utf8"));
    reg.clients[0].audienceProvenance["svc-cus-profile-kyc"] = "unverified source";
    reg.clients[0].audiences.push("svc-cmp-evidence");
    fs.writeFileSync(registryPath, JSON.stringify(reg, null, 2));

    const broken = validateConfigAsCode({ root: tmp });
    assert.ok(broken.findings.some((f) => f.category === "SCHEMA"));
    assert.ok(broken.findings.some((f) => f.category === "RENDER_DRIFT"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("runDriftCheck passes cleanly on compliant partial export and catches realm, client, scope, and inventory drift", async () => {
  const compliant = buildCompliantPartialExport();
  const clean = await runDriftCheck({
    root,
    sourceMode: "live-export",
    liveViewInput: compliant,
    now: "2026-12-05T12:00:00Z"
  });
  assert.equal(clean.exitCode, 0, JSON.stringify(clean.report.findings, null, 2));
  assert.equal(clean.report.status, "IN_SYNC");
  assert.equal(clean.report.summary.totalFindings, 0);

  // Mutate live export across security baseline, client presence, flags, scopes, redirects, and unmanaged clients.
  const drifted = buildCompliantPartialExport();
  drifted.bruteForceProtected = false;
  drifted.sslRequired = "none";
  drifted.resetCredentialsFlow = "reset credentials";
  drifted.clients = drifted.clients.filter((c) => c.clientId !== "svc-cmp-evidence");

  const loanClient = drifted.clients.find((c) => c.clientId === "svc-ln-loan-lifecycle");
  loanClient.directAccessGrantsEnabled = true;
  loanClient.fullScopeAllowed = true;
  loanClient.optionalClientScopes = [];

  const staffWeb = drifted.clients.find((c) => c.clientId === "fintechbankx-staff-web");
  staffWeb.attributes["pkce.code.challenge.method"] = "plain";
  delete staffWeb.authenticationFlowBindingOverrides;

  const tppTemplate = drifted.clients.find((c) => c.clientId === "of-tpp-conformance-template");
  tppTemplate.redirectUris = ["https://evil.example/cb"];

  drifted.clients.push({
    id: "rogue-1",
    clientId: "rogue-out-of-band-client",
    enabled: true,
    publicClient: false,
    fullScopeAllowed: false
  });

  const result = await runDriftCheck({
    root,
    sourceMode: "live-export",
    liveViewInput: drifted,
    now: "2026-12-05T12:00:00Z"
  });
  assert.equal(result.exitCode, 1);
  assert.equal(result.report.status, "DRIFT_DETECTED");
  assert.ok(result.report.summary.critical >= 5);
  assert.equal(result.report.summary.missingClients, 1);
  assert.equal(result.report.summary.unmanagedClients, 1);

  const byKey = (cat, id, field) => result.report.findings.find(
    (f) => f.category === cat && f.resourceId === id && f.field === field
  );
  assert.ok(byKey("REALM_SECURITY", "fintechbankx", "bruteForceProtected"));
  assert.ok(byKey("REALM_SECURITY", "fintechbankx", "sslRequired"));
  assert.ok(byKey("STAFF_FLOW", "fintechbankx", "resetCredentialsFlow"));
  assert.ok(byKey("CLIENT_INVENTORY", "svc-cmp-evidence", "presence"));
  assert.ok(byKey("CLIENT_INVENTORY", "rogue-out-of-band-client", "presence"));
  assert.ok(byKey("CLIENT_CONFIG", "svc-ln-loan-lifecycle", "directAccessGrantsEnabled"));
  assert.ok(byKey("CLIENT_CONFIG", "svc-ln-loan-lifecycle", "fullScopeAllowed"));
  assert.ok(byKey("CLIENT_CONFIG", "svc-ln-loan-lifecycle", "optionalClientScopes"));
  assert.ok(byKey("CLIENT_CONFIG", "fintechbankx-staff-web", "attributes.pkce.code.challenge.method"));
  assert.ok(byKey("STAFF_FLOW", "fintechbankx-staff-web", "authenticationFlowBindingOverrides"));
  assert.ok(byKey("CLIENT_CONFIG", "of-tpp-conformance-template", "redirectUris"));

  const reportSchema = readJson("docs/contracts/schemas/drift-report.schema.json");
  assert.deepEqual(validateJsonSchema(result.report, reportSchema), []);
});

test("runDriftCheck supports live-admin HTTP API and rejects unsupported sourceMode", async () => {
  await assert.rejects(() => runDriftCheck({ root, sourceMode: "invalid-mode" }), /Unsupported sourceMode/);

  const exp = buildCompliantPartialExport();
  const scopeIdByName = new Map(exp.clientScopes.map((s) => [s.name, s.id]));
  const server = http.createServer((req, res) => {
    const u = req.url.split("?")[0];
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (req.method === "POST" && u.endsWith("/protocol/openid-connect/token")) {
      return send(200, { access_token: "mock-admin-token" });
    }
    if (u === "/admin/realms/fintechbankx") {
      return send(200, exp);
    }
    if (u === "/admin/realms/fintechbankx/clients") {
      return send(200, req.url.includes("first=100") ? [] : exp.clients);
    }
    if (u === "/admin/realms/fintechbankx/client-scopes") return send(200, exp.clientScopes);
    if (u === "/admin/realms/fintechbankx/default-default-client-scopes") {
      return send(200, exp.defaultDefaultClientScopes.map((name) => ({ id: scopeIdByName.get(name), name })));
    }
    if (u === "/admin/realms/fintechbankx/default-optional-client-scopes") return send(200, []);
    if (u === "/admin/realms/fintechbankx/roles") return send(200, exp.roles.realm);
    if (u === "/admin/realms/fintechbankx/authentication/flows") {
      return send(200, exp.authenticationFlows.filter((f) => f.topLevel));
    }
    if (u === "/admin/realms/fintechbankx/identity-provider/instances") return send(200, []);
    const execMatch = u.match(/^\/admin\/realms\/fintechbankx\/authentication\/flows\/([^/]+)\/executions$/);
    if (execMatch) {
      const alias = decodeURIComponent(execMatch[1]);
      if (alias === "saml ecp") return send(404, {});
      const flow = exp.authenticationFlows.find((f) => f.alias === alias);
      if (!flow) return send(404, {});
      const rows = [];
      const flatten = (f, level) => {
        for (const e of f.authenticationExecutions || []) {
          const cfgObj = e.authenticatorConfig
            ? exp.authenticatorConfig.find((c) => c.alias === e.authenticatorConfig)
            : undefined;
          const sub = e.authenticatorFlow ? exp.authenticationFlows.find((x) => x.alias === e.flowAlias) : undefined;
          rows.push({
            requirement: e.requirement,
            authenticator: e.authenticator,
            authenticationFlow: Boolean(e.authenticatorFlow),
            flowId: sub?.id,
            authenticationConfig: cfgObj?.alias,
            level
          });
          if (sub) flatten(sub, level + 1);
        }
      };
      flatten(flow, 0);
      return send(200, rows);
    }
    const flowIdMatch = u.match(/^\/admin\/realms\/fintechbankx\/authentication\/flows\/([^/]+)$/);
    if (flowIdMatch) {
      const f = exp.authenticationFlows.find((x) => x.id === decodeURIComponent(flowIdMatch[1]));
      return f ? send(200, f) : send(404, {});
    }
    const cfgMatch = u.match(/^\/admin\/realms\/fintechbankx\/authentication\/config\/([^/]+)$/);
    if (cfgMatch) {
      const c = exp.authenticatorConfig.find((x) => x.alias === decodeURIComponent(cfgMatch[1]));
      return c ? send(200, { id: c.alias, alias: c.alias, config: c.config }) : send(404, {});
    }
    if (u.endsWith("/roles") || u.includes("/scope-mappings/clients/")) return send(200, []);
    return send(404, {});
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    const res = await runDriftCheck({
      root,
      sourceMode: "live-admin",
      env: {
        KEYCLOAK_URL: baseUrl,
        KEYCLOAK_GRANTTYPE: "client_credentials",
        KEYCLOAK_CLIENTID: "bootstrap-admin",
        KEYCLOAK_CLIENTSECRET: "test-placeholder"
      },
      now: "2026-12-05T12:00:00Z"
    });
    assert.equal(res.exitCode, 0, JSON.stringify(res.report.findings, null, 2));
    assert.equal(res.report.status, "IN_SYNC");
  } finally {
    server.close();
  }
});

test("CLI outputs schema-valid JSON and exits 1 on live-export drift", async () => {
  const execFileAsync = promisify(execFile);
  const { stdout } = await execFileAsync(process.execPath, [
    path.join(root, "scripts/realm/drift-check.mjs"),
    "--static",
    "--format",
    "json"
  ]);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.status, "IN_SYNC");
  assert.equal(sha256Hex("abc").length, 64);

  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "fbx37-cli-"));
  const driftedFile = path.join(tmpDir, "export.json");
  const outReport = path.join(tmpDir, "report.json");
  try {
    const drifted = buildCompliantPartialExport();
    drifted.sslRequired = "none";
    fs.writeFileSync(driftedFile, JSON.stringify(drifted));
    await assert.rejects(
      () => execFileAsync(process.execPath, [
        path.join(root, "scripts/realm/drift-check.mjs"),
        "--live-export",
        driftedFile,
        "--out",
        outReport
      ]),
      (err) => err.code === 1 && err.stderr.includes("DRIFT_DETECTED")
    );
    const saved = JSON.parse(fs.readFileSync(outReport, "utf8"));
    assert.equal(saved.status, "DRIFT_DETECTED");
    assert.ok(saved.summary.totalFindings >= 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("reconcileRealmBaseline treats empty tppSpec cleanly and checks declared staff flows", () => {
  const registry = readJson("realm/service-clients.json");
  const desiredRealm = renderRealm(registry);
  const compliant = buildCompliantPartialExport();
  assert.equal(
    reconcileRealmBaseline({ desiredRealm, actualView: compliant, registry }).length,
    0
  );
  assert.equal(
    STAFF_BROWSER_FLOW,
    compliant.clients.find((c) => c.clientId === "fintechbankx-staff-web").authenticationFlowBindingOverrides.browser
  );
});
