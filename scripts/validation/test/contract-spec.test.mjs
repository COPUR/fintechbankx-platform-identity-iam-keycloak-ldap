import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import YAML from "yaml";
import { runDriftCheck, validateJsonSchema } from "../../realm/drift-check.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const readText = (rel) => fs.readFileSync(path.join(root, rel), "utf8");
const readJson = (rel) => JSON.parse(readText(rel));

test("api-manifest.yaml declares existing OpenAPI 3.1.0 and JSON Schema 2020-12 contracts", () => {
  const manifest = YAML.parse(readText("api-manifest.yaml"));
  assert.equal(manifest.schemaVersion, "1.0");
  assert.equal(manifest.productFamily, "FBX");
  assert.equal(manifest.boundedContext, "identity_access_management");
  assert.ok(manifest.kaneoCards.includes("FBX-37"));
  assert.ok(manifest.interfaces.length >= 5);

  for (const iface of manifest.interfaces) {
    assert.ok(fs.existsSync(path.join(root, iface.path)), `missing contract file ${iface.path}`);
  }
});

test("OpenAPI 3.1.0 contract satisfies draft 2020-12 rules, FAPI2 security schemes, and RFC 9457 ProblemDetails", () => {
  const raw = readText("docs/contracts/openapi/identity-drift-control-v1.yaml");
  assert.equal(raw.includes("nullable: true"), false, "OpenAPI 3.1.0 must not use OpenAPI 3.0 nullable: true");

  const doc = YAML.parse(raw);
  assert.equal(doc.openapi, "3.1.0");
  assert.equal(doc.jsonSchemaDialect, "https://json-schema.org/draft/2020-12/schema");
  assert.ok(doc.paths["/api/v1/identity/realms/{realm}/config-as-code"]?.get);
  assert.ok(doc.paths["/api/v1/identity/realms/{realm}/drift-checks"]?.post);

  assert.equal(doc.components.securitySchemes.bearerAuth.scheme, "bearer");
  assert.equal(doc.components.securitySchemes.dpopProof.in, "header");
  assert.equal(doc.components.securitySchemes.dpopProof.name, "DPoP");

  const driftPost200Ref = doc.paths["/api/v1/identity/realms/{realm}/drift-checks"]
    .post.responses["200"].content["application/json"].schema.$ref;
  assert.equal(driftPost200Ref, "./../schemas/drift-report.schema.json");

  const problemSchema = doc.components.schemas.ProblemDetails;
  assert.equal(problemSchema.additionalProperties, false);
  for (const field of ["type", "title", "status", "code", "detail", "instance"]) {
    assert.ok(problemSchema.required.includes(field));
  }
});

test("all committed realm config-as-code files validate cleanly against JSON Schemas and drift report conforms", async () => {
  const pairs = [
    ["realm/service-clients.json", "docs/contracts/schemas/service-clients.schema.json"],
    ["realm/tpp-clients.json", "docs/contracts/schemas/tpp-clients.schema.json"],
    ["realm/admin-permissions.json", "docs/contracts/schemas/admin-permissions.schema.json"]
  ];
  for (const [dataPath, schemaPath] of pairs) {
    const errors = validateJsonSchema(readJson(dataPath), readJson(schemaPath));
    assert.deepEqual(errors, [], `${dataPath} failed schema validation:\n${errors.join("\n")}`);
  }

  const { report, exitCode } = await runDriftCheck({ root, sourceMode: "static" });
  assert.equal(exitCode, 0);
  assert.equal(report.status, "IN_SYNC");
  assert.deepEqual(
    validateJsonSchema(report, readJson("docs/contracts/schemas/drift-report.schema.json")),
    []
  );
});
