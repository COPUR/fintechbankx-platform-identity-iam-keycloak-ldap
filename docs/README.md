# Documentation

Service-level architecture, contracts, and test references for `fintechbankx-platform-identity-iam-keycloak-ldap`.

- [Realm as code](identity/REALM_AS_CODE.md): realm `fintechbankx`, client registry, audiences, FAPI 2.0 policies, identity-owned TPP onboarding (DCR closed), local import evidence
- [Config-as-Code Schemas & Drift Checks](identity/CONFIG_DRIFT_CONTRACTS.md): OpenAPI 3.1.0 & JSON Schema 2020-12 contracts and deterministic drift reconciliation (`FBX-37` / `ST-003`)
- [Keycloak on EKS](identity/KEYCLOAK_ON_EKS.md): operator, overlays, Aurora, install order, service integration, resilience
- [Non-prod HA runbook](identity/NON_PROD_HA_RUNBOOK.md): non-prod (`dev` / `staging`) Keycloak HA and Aurora PostgreSQL HA topology, verification commands, and failover drills
- [Directory federation](identity/DIRECTORY_FEDERATION.md): OpenLDAP (dev/staging), AWS Managed Microsoft AD (prod), group-to-role mapping
- [Client credential delivery](identity/CLIENT_SECRET_DELIVERY.md): `<env>/<service-slug>/oidc-client`, publish script, rotation
- [Cell-based architecture plan](architecture/CELL_BASED_ARCHITECTURE_IMPLEMENTATION_PLAN.md)
- [Publication Guardrails](publication/PUBLICATION_GUARDRAILS.md)
