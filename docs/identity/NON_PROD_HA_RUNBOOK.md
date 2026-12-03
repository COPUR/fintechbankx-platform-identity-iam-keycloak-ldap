# Non-Prod Keycloak HA & PostgreSQL HA Runbook (Proposed)

Status: **Proposed** (manifest and Terraform baseline validated in Git; live EKS/Aurora deployment and failover drill evidence are not yet recorded).

This runbook covers the non-production (`dev` and `staging`) High Availability (HA) topology, rollout sequence, health verification, and failover drill procedure for Keycloak 26.7.5 with Aurora PostgreSQL Serverless v2 on EKS (backlog item `ST-001` / `FBX-38`).

## Architecture Topology (Non-Prod HA)

```mermaid
flowchart TB
    subgraph Edge["Istio Ingress Gateway (TLS termination)"]
        IGW["identity.<env>.fintechbankx.example"]
    end

    subgraph EKS["EKS Namespace: identity (Istio STRICT mTLS)"]
        OP["Keycloak Operator 26.7.5"]
        HPA["HPA: dev 2-4 / staging 3-6 (CPU 70%)"]
        PDB["PDB: dev minAvailable 1 / staging minAvailable 2"]

        subgraph KC["Keycloak HA Cluster (AZ Hard Spread, Hostname Soft Spread)"]
            KC1["Keycloak Pod 1 (AZ-a)"]
            KC2["Keycloak Pod 2 (AZ-b)"]
            KC3["Keycloak Pod 3 (AZ-c, staging)"]
        end

        JG["Headless Services: keycloak-discovery (7800) & keycloak-jgroups-fd (57800)"]
        LDAP["OpenLDAP StatefulSet (StartTLS :389, synthetic staff only)"]
        JOB["Realm Import Job (PostSync: config-cli, admin-permissions, tpp-onboarding)"]
        ESO["ExternalSecrets (keycloak-db, bootstrap-admin, ldap-bind)"]
    end

    subgraph AWS["AWS Non-Prod Data & Secrets Plane (me-central-1)"]
        subgraph Aurora["Aurora PostgreSQL 16.4 Serverless v2 (Multi-AZ Private Subnets)"]
            WR["Writer Instance (AZ-a)"]
            RD["Reader Instance (AZ-b, staging HA failover target)"]
        end
        SM["AWS Secrets Manager + KMS"]
    end

    IGW -->|"HTTP 8080 inside STRICT mTLS"| KC1
    IGW -->|"HTTP 8080 inside STRICT mTLS"| KC2
    IGW -->|"HTTP 8080 inside STRICT mTLS"| KC3
    OP -.->|"Reconciles Keycloak CR"| KC
    HPA -.->|"Scales CR instances"| KC
    PDB -.->|"Protects quorum during drains"| KC
    KC1 <-->|"Infinispan JGroups mTLS 7800 / 57800"| KC2
    KC2 <-->|"Infinispan JGroups mTLS 7800 / 57800"| KC3
    KC -.->|"Service discovery"| JG
    KC -->|"JDBC_PING + PostgreSQL TLS verify-full :5432"| WR
    WR -.->|"Storage replication / ~30s failover"| RD
    KC -->|"StartTLS :389"| LDAP
    JOB -->|"HTTP 8080 PostSync"| KC
    ESO -->|"Syncs runtime credentials"| SM
    ESO -.->|"Mounts Secrets"| KC
```

## Non-Prod HA Configuration Matrix

| Layer / Control | `dev` Overlay / Tfvars | `staging` Overlay / Tfvars | Source of Truth |
|---|---|---|---|
| Keycloak Replicas (`spec.instances`) | `2` | `3` | `deploy/kustomize/overlays/{dev,staging}/kustomization.yaml` |
| PodDisruptionBudget (`minAvailable`) | `1` | `2` | `deploy/kustomize/base/pdb.yaml` + overlay patch |
| HorizontalPodAutoscaler (`min` / `max`) | `2` / `4` (CPU 70%) | `3` / `6` (CPU 70%) | `deploy/kustomize/base/hpa.yaml` + overlay patch |
| Topology Spread | Zone hard (`maxSkew: 1`), host soft | Zone hard (`maxSkew: 1`), host soft | `deploy/kustomize/base/keycloak.yaml` |
| Distributed Cache Discovery | Infinispan `JDBC_PING` (7800, 57800) | Infinispan `JDBC_PING` (7800, 57800) | `deploy/kustomize/base/jgroups-service.yaml` |
| Aurora PostgreSQL Instances | `1` default (`2` to test Multi-AZ failover) | `2` (Multi-AZ writer + reader) | `deploy/terraform/environments/{dev,staging}.tfvars.example` |
| Aurora Private Subnets | 3 AZs (`>= 2` enforced by Terraform) | 3 AZs (`>= 2` enforced by Terraform) | `deploy/terraform/variables.tf` |
| Aurora Capacity (ACU) | `0.5` min / `4` max | `0.5` min / `8` max | `deploy/terraform/environments/{dev,staging}.tfvars.example` |
| Aurora Backup Retention / Deletion Protection | `7` days / `false` | `14` days / `true` | `deploy/terraform/environments/{dev,staging}.tfvars.example` |
| Database Transport Security | `rds.force_ssl` + RDS CA bundle (`verify-full`) | `rds.force_ssl` + RDS CA bundle (`verify-full`) | `deploy/kustomize/base/keycloak.yaml` |
| Directory Federation | In-cluster OpenLDAP (StartTLS :389) | In-cluster OpenLDAP (StartTLS :389) | `deploy/kustomize/components/openldap/` |

`staging` is the primary non-prod Multi-AZ PostgreSQL HA environment (`aurora_instance_count = 2`, 3 Keycloak pods across 3 AZs). `dev` defaults to a single Aurora writer for cost efficiency while preserving Multi-AZ subnet placement and 2 Keycloak pods; set `aurora_instance_count = 2` in `dev.tfvars` whenever testing database failover in `dev`.

## Non-Prod Rollout Pre-Flight Checklist

Before applying manifests to a non-prod EKS cluster (`<env>` = `dev` or `staging`):

1. **Cluster prerequisites**: `identity` namespace exists with `istio-injection=enabled`; `ClusterSecretStore` `aws-secrets-manager-platform` and `aws-secrets-manager` are ready; `ConfigMap` `rds-ca-bundle` (`global-bundle.pem`) and `fintechbankx-internal-ca` are published in `identity` by trust-manager.
2. **Terraform PostgreSQL HA & Secrets**:
   - Copy `deploy/terraform/environments/<env>.backend.hcl.example` and `<env>.tfvars.example`, filling VPC, at least two private subnets in separate AZs, and workload security group IDs.
   - Run `terraform init`, `terraform plan`, and `terraform apply` under `deploy/terraform`.
   - Record output `keycloak_db_writer_endpoint` into `deploy/kustomize/overlays/<env>/identity-environment.yaml` (`data.databaseHost`).
3. **Database role & Secrets Manager bootstrap**:
   - Follow steps 3-5 of [KEYCLOAK_ON_EKS.md](KEYCLOAK_ON_EKS.md) to create `keycloak_app`, populate `<env>/identity-keycloak/db-app`, `<env>/identity-keycloak/bootstrap-admin-client`, `<env>/identity-keycloak/ldap-bind`, `<env>/identity-openldap/admin`, and publish service OIDC client secrets.
4. **Operator & Overlay Apply**:
   - Apply the operator once per cluster: `kubectl apply -k deploy/kustomize/operator`.
   - Apply the non-prod overlay: `kubectl apply -k deploy/kustomize/overlays/<env>`.

## HA Health & Cluster Verification Commands

Run these checks after rollout (replace `<env>` with `dev` or `staging`):

```bash
# 1. Keycloak CR ready and expected replica count active
kubectl -n identity get keycloak keycloak -o wide
kubectl -n identity get pods -l app.kubernetes.io/instance=keycloak -o wide

# 2. Verify pods are spread across distinct Availability Zones
kubectl -n identity get pods -l app.kubernetes.io/instance=keycloak \
  -o custom-columns=POD:.metadata.name,NODE:.spec.nodeName,STATUS:.status.phase

# 3. Verify PDB, HPA, and JGroups discovery Services
kubectl -n identity get pdb keycloak
kubectl -n identity get hpa keycloak
kubectl -n identity get svc keycloak keycloak-discovery keycloak-jgroups-fd

# 4. Check Keycloak management health endpoints (:9000) and JGroups cluster view
kubectl -n identity exec keycloak-0 -c keycloak -- \
  curl -fsS http://127.0.0.1:9000/health/ready
kubectl -n identity logs -l app.kubernetes.io/instance=keycloak -c keycloak --tail=100 \
  | grep -E "ISPN000094|JGROUPS|JDBC_PING"

# 5. Confirm OIDC discovery and JWKS endpoints respond in-cluster
kubectl -n identity exec keycloak-0 -c keycloak -- \
  curl -fsS http://keycloak.identity.svc.cluster.local:8080/realms/fintechbankx/.well-known/openid-configuration

# 6. Confirm Realm Import PostSync Job succeeded
kubectl -n identity get job keycloak-realm-import
```

## Non-Prod Failover Drills (Evidence Required Before Go-Live)

Evidence from live non-prod drills is not yet captured; execute and archive outputs under `docs/operations/evidence/` once the non-prod EKS cluster is provisioned:

1. **Keycloak Pod-Kill Drill (`staging`)**:
   - Generate steady token/JWKS traffic against `keycloak.identity.svc.cluster.local:8080`.
   - Delete one pod (`kubectl -n identity delete pod keycloak-0`).
   - **Pass criteria**: zero failed token/JWKS requests while the remaining 2 pods serve traffic; PDB maintains `minAvailable: 2` on voluntary evictions; replacement pod rejoins the Infinispan cluster and passes `/health/ready`.
2. **Aurora PostgreSQL Multi-AZ Failover Drill (`staging`, `aurora_instance_count = 2`)**:
   - Trigger a cluster failover via AWS RDS (`aws rds failover-db-cluster --db-cluster-identifier staging-identity-keycloak`).
   - **Pass criteria**: reader promotes to writer within ~30 s; existing access tokens remain valid via cached JWKS during promotion; Keycloak pods recover `/health/ready` automatically without manual restart.
3. **PostSync Realm Re-Import During Traffic**:
   - Re-run `keycloak-realm-import` while OIDC traffic is active.
   - **Pass criteria**: `keycloak-config-cli`, `admin-permissions`, and `tpp-onboarding --verify-live` all succeed idempotently with zero token-issuance interruption.
