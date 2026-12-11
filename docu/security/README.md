# Security

Guides for administrators who secure a BaSyx Go deployment and for API users
who work with access rights. For how authentication and authorization are
implemented, see the [security architecture](../developer/security_architecture.md).

| You want to | Read |
| --- | --- |
| Understand OIDC, ABAC and the request flow | [Security architecture](../developer/security_architecture.md) |
| Store and manage ABAC policies in PostgreSQL | [ABAC policy repository](ABAC_POLICY_REPOSITORY.md) |
| Review the database enforcement design and qualification gates | [Refactor plan](POLICY_ENFORCEMENT_REFACTOR_PLAN.md) |
| Check the one-way migration, service scopes and startup publishers | [Cutover guide](POLICY_ENFORCEMENT_CUTOVER.md) |
| Check which service operations and policy inputs qualify | [Operation inventory](POLICY_ENFORCEMENT_OPERATIONS.md) · [Policy corpus](POLICY_ENFORCEMENT_POLICY_CORPUS.md) |
| Find the fields and methods targeted for 2.0 deprecation | [Deprecation register](POLICY_ENFORCEMENT_REFACTOR_PLAN.md#deprecation-and-eventual-deletion) |
| Let users share their own resources | [ReBAC overview](rebac/README.md) |
| Check which rights AAS Registry operations need | [AAS Registry security](REGISTRY_SECURITY.md) |
| Operate history evidence for NIS2 | [NIS2 history evidence](NIS2_HISTORY_EVIDENCE.md) |
| Verify image signatures, provenance and SBOMs | [Supply chain security](SUPPLY_CHAIN_SECURITY.md) |
| Export a Keycloak realm | [Keycloak realm export](keycloak/KEYCLOAK_REALM_EXPORT_README.md) |
