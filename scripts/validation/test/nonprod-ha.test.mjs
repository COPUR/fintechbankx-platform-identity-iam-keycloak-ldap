// Non-prod Keycloak HA and Aurora PostgreSQL HA contract checks (FBX-38 / ST-001).
// Uses Node.js built-ins only so it runs both in CI (npm test) and offline.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8");

function tfvarsInt(text, key) {
  const m = text.match(new RegExp(`^\\s*${key}\\s*=\\s*(\\d+)\\s*$`, "m"));
  assert.ok(m, `missing integer ${key}`);
  return Number(m[1]);
}

function tfvarsBool(text, key) {
  const m = text.match(new RegExp(`^\\s*${key}\\s*=\\s*(true|false)\\s*$`, "m"));
  assert.ok(m, `missing boolean ${key}`);
  return m[1] === "true";
}

function tfvarsList(text, key) {
  const m = text.match(new RegExp(`^\\s*${key}\\s*=\\s*\\[([^\\]]*)\\]`, "m"));
  assert.ok(m, `missing list ${key}`);
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
}

function overlayPatchInt(kustomizationText, kind, jsonPath) {
  const escapedPath = jsonPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const targetRe = new RegExp(
    `target:\\s*\\n\\s*kind:\\s*${kind}\\s*\\n\\s*name:\\s*keycloak[\\s\\S]*?path:\\s*${escapedPath}\\s*\\n\\s*value:\\s*(\\d+)`,
  );
  const m = kustomizationText.match(targetRe);
  assert.ok(m, `missing patch ${kind} ${jsonPath}`);
  return Number(m[1]);
}

test("base Keycloak manifests configure Multi-AZ HA, JGroups FD service, PDB, and HPA", () => {
  const baseKustomization = read("deploy/kustomize/base/kustomization.yaml");
  for (const res of ["keycloak.yaml", "jgroups-service.yaml", "pdb.yaml", "hpa.yaml"]) {
    assert.match(baseKustomization, new RegExp(`-\\s+${res.replace(".", "\\.")}`), `base kustomization includes ${res}`);
  }

  const kc = read("deploy/kustomize/base/keycloak.yaml");
  assert.match(kc, /^\s*instances:\s*3\s*$/m, "base Keycloak CR defaults to 3 instances");
  assert.match(kc, /^\s*vendor:\s*postgres\s*$/m, "base Keycloak CR uses postgres");
  assert.match(kc, /^\s*port:\s*5432\s*$/m, "base Keycloak CR targets PostgreSQL port 5432");
  assert.match(kc, /topologyKey:\s*topology\.kubernetes\.io\/zone[\s\S]*?whenUnsatisfiable:\s*DoNotSchedule/, "hard zone spread");
  assert.match(kc, /topologyKey:\s*kubernetes\.io\/hostname[\s\S]*?whenUnsatisfiable:\s*ScheduleAnyway/, "soft hostname spread");
  assert.match(kc, /httpManagement:\s*\n\s*port:\s*9000/, "management port 9000 configured");
  assert.match(kc, /name:\s*health-enabled\s*\n\s*value:\s*"true"/, "health probes enabled");
  assert.match(kc, /name:\s*metrics-enabled\s*\n\s*value:\s*"true"/, "metrics enabled");
  assert.match(kc, /serviceMonitor:\s*\n\s*enabled:\s*true/, "ServiceMonitor enabled");
  assert.match(kc, /update:\s*\n\s*strategy:\s*Auto/, "operator update strategy Auto");

  const jgroups = read("deploy/kustomize/base/jgroups-service.yaml");
  assert.match(jgroups, /name:\s*keycloak-jgroups-fd/);
  assert.match(jgroups, /clusterIP:\s*None/);
  assert.match(jgroups, /publishNotReadyAddresses:\s*true/);
  assert.match(jgroups, /port:\s*57800/);
  assert.match(jgroups, /app:\s*keycloak/);
  assert.match(jgroups, /app\.kubernetes\.io\/instance:\s*keycloak/);

  const pdb = read("deploy/kustomize/base/pdb.yaml");
  assert.match(pdb, /kind:\s*PodDisruptionBudget/);
  assert.match(pdb, /minAvailable:\s*2/);
  assert.match(pdb, /app:\s*keycloak/);
  assert.match(pdb, /app\.kubernetes\.io\/instance:\s*keycloak/);

  const hpa = read("deploy/kustomize/base/hpa.yaml");
  assert.match(hpa, /kind:\s*HorizontalPodAutoscaler/);
  assert.match(hpa, /apiVersion:\s*k8s\.keycloak\.org\/v2beta1/);
  assert.match(hpa, /minReplicas:\s*3/);
  assert.match(hpa, /maxReplicas:\s*9/);
  assert.match(hpa, /averageUtilization:\s*70/);
});

test("non-prod overlays (dev and staging) maintain valid Keycloak HA replicas, PDB, and HPA bounds", () => {
  const expected = {
    dev: { minInstances: 2, minPdb: 1 },
    staging: { minInstances: 3, minPdb: 2 },
  };

  for (const [env, bounds] of Object.entries(expected)) {
    const kustomization = read(`deploy/kustomize/overlays/${env}/kustomization.yaml`);
    const instances = overlayPatchInt(kustomization, "Keycloak", "/spec/instances");
    const minAvailable = overlayPatchInt(kustomization, "PodDisruptionBudget", "/spec/minAvailable");
    const minReplicas = overlayPatchInt(kustomization, "HorizontalPodAutoscaler", "/spec/minReplicas");
    const maxReplicas = overlayPatchInt(kustomization, "HorizontalPodAutoscaler", "/spec/maxReplicas");

    assert.ok(instances >= bounds.minInstances, `${env}: instances (${instances}) >= ${bounds.minInstances}`);
    assert.ok(minAvailable >= bounds.minPdb, `${env}: PDB minAvailable (${minAvailable}) >= ${bounds.minPdb}`);
    assert.ok(minAvailable < instances, `${env}: PDB minAvailable (${minAvailable}) < instances (${instances}) so drains do not deadlock`);
    assert.equal(minReplicas, instances, `${env}: HPA minReplicas matches Keycloak spec.instances`);
    assert.ok(maxReplicas > minReplicas, `${env}: HPA maxReplicas (${maxReplicas}) > minReplicas (${minReplicas})`);

    assert.match(kustomization, /\.\.\/\.\.\/components\/openldap/, `${env} includes openldap component`);
    assert.match(kustomization, /\.\.\/\.\.\/components\/environment/, `${env} includes environment component`);

    const envCm = read(`deploy/kustomize/overlays/${env}/identity-environment.yaml`);
    assert.match(envCm, new RegExp(`environment:\\s*${env}\\b`), `${env} identity-environment sets environment`);
    assert.match(envCm, new RegExp(`databaseName:\\s*db_idn_keycloak_ldap_${env}\\b`), `${env} databaseName matches environment`);
    assert.match(envCm, new RegExp(`identityUrl:\\s*https://identity\\.${env}\\.fintechbankx\\.example\\b`), `${env} identityUrl matches environment`);
  }
});

test("Terraform Aurora PostgreSQL configuration enforces Multi-AZ subnets and HA in staging and prod", () => {
  const variables = read("deploy/terraform/variables.tf");
  assert.match(
    variables,
    /variable "private_subnet_ids"[\s\S]*?validation\s*\{[\s\S]*?length\(var\.private_subnet_ids\)\s*>=\s*2/,
    "private_subnet_ids enforces at least 2 subnets across AZs",
  );
  assert.match(
    variables,
    /variable "aurora_instance_count"[\s\S]*?default\s*=\s*2[\s\S]*?validation\s*\{[\s\S]*?var\.aurora_instance_count\s*>=\s*1/,
    "aurora_instance_count defaults to 2 and validates >= 1",
  );

  const mainTf = read("deploy/terraform/main.tf");
  assert.match(mainTf, /module "keycloak_db"/);
  assert.match(mainTf, /modules\/aurora-postgresql/);
  assert.match(mainTf, /instance_count\s*=\s*var\.aurora_instance_count/);
  assert.match(mainTf, /subnet_ids\s*=\s*var\.private_subnet_ids/);
  assert.match(mainTf, /deletion_protection\s*=\s*var\.deletion_protection/);

  const devTfvars = read("deploy/terraform/environments/dev.tfvars.example");
  assert.ok(tfvarsList(devTfvars, "private_subnet_ids").length >= 2, "dev lists at least 2 AZ subnets");
  assert.ok(tfvarsInt(devTfvars, "aurora_instance_count") >= 1, "dev aurora_instance_count >= 1");

  const stagingTfvars = read("deploy/terraform/environments/staging.tfvars.example");
  assert.ok(tfvarsList(stagingTfvars, "private_subnet_ids").length >= 2, "staging lists at least 2 AZ subnets");
  assert.ok(tfvarsInt(stagingTfvars, "aurora_instance_count") >= 2, "staging configures Multi-AZ PostgreSQL HA (>= 2 instances)");
  assert.equal(tfvarsBool(stagingTfvars, "deletion_protection"), true, "staging enables deletion protection");
  assert.ok(tfvarsInt(stagingTfvars, "backup_retention_days") >= 14, "staging backup retention >= 14 days");

  const prodTfvars = read("deploy/terraform/environments/prod.tfvars.example");
  assert.ok(tfvarsList(prodTfvars, "private_subnet_ids").length >= 2, "prod lists at least 2 AZ subnets");
  assert.ok(tfvarsInt(prodTfvars, "aurora_instance_count") >= 3, "prod configures >= 3 Aurora instances");
  assert.equal(tfvarsBool(prodTfvars, "deletion_protection"), true, "prod enables deletion protection");
});

test("non-prod HA runbook documents topology diagram, dev/staging matrix, and is linked from docs", () => {
  const runbook = read("docs/identity/NON_PROD_HA_RUNBOOK.md");
  assert.match(runbook, /```mermaid\nflowchart TB/, "runbook includes Mermaid topology diagram");
  assert.match(runbook, /Status:\s*\*\*Proposed\*\*/, "runbook states Proposed status without claiming live deployment");
  assert.match(runbook, /Keycloak Pod-Kill Drill/, "runbook includes pod-kill drill");
  assert.match(runbook, /Aurora PostgreSQL Multi-AZ Failover Drill/, "runbook includes Aurora failover drill");
  assert.match(runbook, /keycloak-jgroups-fd/, "runbook verifies JGroups failure-detection service");

  const eksDoc = read("docs/identity/KEYCLOAK_ON_EKS.md");
  assert.match(eksDoc, /NON_PROD_HA_RUNBOOK\.md/, "KEYCLOAK_ON_EKS.md links to NON_PROD_HA_RUNBOOK.md");
  assert.deepEqual(
    eksDoc.match(/sslmode=[A-Za-z-]+/gi),
    ["sslmode=verify-full"],
    "KEYCLOAK_ON_EKS.md keeps exactly one sslmode mention",
  );

  const docsReadme = read("docs/README.md");
  assert.match(docsReadme, /identity\/NON_PROD_HA_RUNBOOK\.md/, "docs/README.md links to NON_PROD_HA_RUNBOOK.md");
});
