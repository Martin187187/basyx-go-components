# PostgreSQL authorization inside the Submodel Repository

This prototype runs **inside the existing submodelrepositoryservice**.
There is no additional service or executable. Enable the read-only PostgreSQL
authorization profile with `RLS_PV_ENABLED=true`.

The profile reads existing Submodel, SubmodelElement and Property storage through
RLS and protected views. It demonstrates ABAC, a ReBAC viewer grant, nested item
hiding, value masking, hierarchy navigation, filtering and counting.

The executable chooses this profile before opening the legacy writer pools,
initializing jobs/event feeds, or installing legacy ABAC/ReBAC routes. Unsupported
APIs have no fallback to the legacy implementation. With the flag absent/false,
the existing Submodel Repository behavior is retained. Registries are unchanged.

## Run the example

Requirements: the repository Go toolchain and Docker Compose or Podman Compose.
The example binds its PostgreSQL, Keycloak and repository ports to localhost.
All credentials below are disposable demo credentials.

On Windows/Podman, the verified Python Compose provider can be installed locally:

```powershell
python -m venv .cache/rls-pv-tools
./.cache/rls-pv-tools/Scripts/python.exe -m pip install podman-compose==1.6.0
$env:PODMAN_COMPOSE_PROVIDER = (Resolve-Path .cache/rls-pv-tools/Scripts/podman-compose.exe).Path
```

From the repository root, start a fresh example database and the optional
Keycloak demo. The configuration container applies the production migration
chain through v1.2.4; seed inserts real Submodel rows and security metadata:

```powershell
podman compose -f examples/BaSyxRLSPVExample/compose.yaml --profile demo up -d --build
podman compose -f examples/BaSyxRLSPVExample/compose.yaml --profile demo ps -a
podman compose -f examples/BaSyxRLSPVExample/compose.yaml --profile demo logs seed keycloak
```

Wait for seed to exit successfully and for Keycloak's realm import to finish.
The fixture intentionally fails if its demo roles or resources already exist.

Start the **normal Submodel Repository executable** in the first terminal:

```powershell
$env:RLS_PV_ENABLED = 'true'
$env:RLS_PV_READER_DSN = 'postgres://rls_demo_reader:reader-demo-only@127.0.0.1:15432/basyxTestDB?sslmode=disable'
$env:RLS_PV_BROKER_DSN = 'postgres://rls_demo_broker:broker-demo-only@127.0.0.1:15432/basyxTestDB?sslmode=disable'
$env:RLS_PV_ISSUER = 'http://localhost:18080/realms/rls-pv'
$env:RLS_PV_AUDIENCE = 'rls-pv'
$env:SERVER_HOST = '127.0.0.1'
$env:SERVER_PORT = '5080'
go run ./cmd/submodelrepositoryservice
```

Normal server host/port, context path, HTTP timeouts, CORS, health and lifecycle
settings apply. Issuer and audience are mandatory; anonymous access is disabled.
An invalid RLS_PV_ENABLED value fails startup. Only the two restricted DSNs are
used for data access in this profile; the legacy POSTGRES_* pool is not opened.
Legacy ABAC/ReBAC configuration does not contribute grants or masks in this mode.

In a second terminal, obtain a token and call the existing Submodel/SME paths:

```powershell
$form = @{
  client_id = 'rls-pv'
  grant_type = 'password'
  username = 'bob'
  password = 'demo-only'
}
$token = (Invoke-RestMethod -Method Post -Uri 'http://localhost:18080/realms/rls-pv/protocol/openid-connect/token' -Body $form).access_token
$headers = @{ Authorization = "Bearer $token" }
$id = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('urn:example:rls:technical-data')).TrimEnd('=').Replace('+','-').Replace('/','_')
$base = "http://127.0.0.1:5080/submodels/$id/submodel-elements"

Invoke-RestMethod "http://127.0.0.1:5080/submodels/$id" -Headers $headers | ConvertTo-Json -Depth 20
Invoke-RestMethod "$base/OperatingData.Temperature" -Headers $headers
Invoke-RestMethod "$base/OperatingData.MaskedReading" -Headers $headers
Invoke-RestMethod ($base + '/$count?idShort=PurchasePrice') -Headers $headers
Invoke-RestMethod ($base + '/$count?idShort=MaskedReading&minValue=1') -Headers $headers
```

Bob sees Temperature = 75 and MaskedReading's metadata, with its value omitted.
Both count calls return `{"count":0}`. With an alice token, ServiceNote and the
unmasked MaskedReading value become readable. Keycloak's password grant is used
only to simplify this localhost demo; it is not a production login recommendation.

Stop the repository with Ctrl+C and clean up only this example's containers:

```powershell
podman compose -f examples/BaSyxRLSPVExample/compose.yaml --profile demo down -v
```

## Supported API

All data routes require a valid bearer token. Identifiers are base64url encoded.

| Route | Result |
|---|---|
| GET /submodels | Up to 100 Submodels, each with its authorized core hierarchy |
| GET /submodels/{id} | One authorized core hierarchy |
| GET /submodels/{id}/submodel-elements | Root elements with authorized descendants |
| GET /submodels/{id}/submodel-elements/{idShortPath} | One Property or collection subtree |
| GET /submodels/{id}/submodel-elements/$query | Prototype extension: flat filtered view rows |
| GET /submodels/{id}/submodel-elements/$count | Prototype extension: count the same filtered rows |

The first four use the existing repository URL paths. Lists include result and
paging_metadata. This is a **subset** of the repository API: supported core
fields for Properties and SubmodelElementCollections, dot-separated SME paths,
and no list navigation. Descriptions, semantic IDs, qualifiers and other payload
metadata are outside this representation. Other SME types and their descendant
trees are denied. Full AAS serialization fidelity is not claimed.

Standard read variants and query parameters are not implemented in this profile;
unsupported parameters are rejected. The two extensions accept idShort and
minValue. minValue means the visible numeric Property value is at least the
supplied finite number. Their Submodel scope comes from the URL and cannot be
overridden by a query parameter. Unknown/duplicate parameters are rejected.

There is no paging protocol yet. More than 1,000 selected elements returns 413
rather than a silently truncated hierarchy. Each data read has a five-second
request budget and a four-second PostgreSQL statement timeout.
Direct SME reads currently build the authorized bounded Submodel tree before
following the requested path.

Writes, old QL endpoints, metadata/value/history/signed variants, attachments,
operations, exports and security management routes are not registered.
The previous prototype's global /elements endpoints are also gone.
There is no privileged fallback.

## Example data and rules

```text
Submodel: TechnicalData
└── OperatingData                         item tier 0
    ├── Temperature = 75                  item 0, value 0
    ├── ServiceNote = "Bearing needs..."   item 1, value 1
    ├── PurchasePrice = 12000              item 2, value 2
    ├── MaskedReading = 888                item 0, value 1
    ├── PrivateCollection                 item 1
    │   └── RestrictedChild = 123          item 0, value 0
    └── UnregisteredSecret                no security registration
```

Private security metadata assigns tenant Acme, plant Berlin and ordered tiers
0 = public, 1 = internal, 2 = finance. These labels are our authorization model,
not additional AAS schema fields. "Public" still requires a tenant match and a
read grant. Real finance/engineering categories may need independent dimensions.

| User | Attributes / relationship | Visibility |
|---|---|---|
| alice | Acme, clearance 1, maintainer assigned to Berlin | Temperature, ServiceNote, MaskedReading and PrivateCollection with its child; no PurchasePrice |
| bob | Acme, clearance 0, explicit viewer of TechnicalData | Temperature; MaskedReading metadata only |
| mallory | Other tenant, clearance 2, maintainer and viewer grant | No access to TechnicalData |
| carol | Acme, clearance 2, maintainer assigned to Berlin | All registered sample items |
| unknown subject | No principal row | Empty Submodel list; resource reads return 404 |

UnregisteredSecret is invisible to every caller of this profile. A separate
raw payload contains payloadMustNeverLeak and is never selected by these views.

The single policy combines mandatory boundaries with alternative grants:

```text
allow_read(resource) =
    registered, structurally valid hierarchy ending at a Submodel
    AND every ancestor matches the caller's tenant
    AND every ancestor's item tier <= caller clearance
    AND (
        caller is a maintainer assigned to every plant in the hierarchy
        OR caller is a viewer of the containing Submodel
    )

allow_value(resource) =
    allow_read(resource)
    AND resource.value_tier <= caller clearance
```

The maintenance rule is ABAC; the viewer relationship is ReBAC.
Sharing cannot override tenant or clearance restrictions.
Issuer and subject come from the verified token; other attributes come from
protected principal rows. The formula is fixed SQL in this prototype, without
a legacy policy compiler or editor.

A masked item still exists: Bob may count MaskedReading by name, but cannot
select/count it using a predicate on the hidden value. A low-tier child beneath
a hidden collection remains hidden. Hidden resource reads and absent resources
both return 404.

## Architecture

```mermaid
flowchart TD
  U["Caller + OIDC token"] --> S["Existing submodelrepositoryservice"]
  S --> M["RLS_PV_ENABLED read-only profile"]
  M --> R["Restricted reader transaction"]
  R --> B["Broker binds verified issuer/subject to backend PID + xid8"]
  B --> C["Private request context, expires after 15 seconds"]
  R --> V["aas_read protected views"]
  C --> P["Database ABAC/ReBAC policy"]
  P --> G["RLS on resource registry"]
  G --> V
  D["Existing Submodel / SME / Property storage"] --> V
  V --> O["Native Submodel/SME reads, filtered rows and counts"]
```

RLS is enabled on the new basyx_rls.resource authorization registry.
Protected security_barrier views join permitted registry rows to the existing
live storage. There is no duplicate payload store. The existing public storage
tables do not receive new RLS policies in this prototype; restricted privileges
and the view boundary protect them from this profile's reader.

Masking happens inside the view, including the numeric column used by filters.
GOQU generates prepared queries over that representation. The Go code performs
business selection and tree assembly, not a second ABAC/ReBAC masking decision.
Arbitrary submitted SQL is not implemented.

### Roles and identity binding

| Role | Capability |
|---|---|
| Migration administrator | Installs the patch; never used for profile requests |
| basyx_rls_pv_policy | NOLOGIN owner of private metadata and policy functions |
| basyx_rls_pv_view | NOLOGIN view owner; selected storage reads, subject to registry RLS |
| basyx_rls_pv_reader | SELECT on approved views; no raw storage/policy-table access |
| basyx_rls_pv_broker | Bind/unbind request identities; no data-view access |

The broker is a database role and connection pool inside the same repository
process, not another deployed service.

Startup checks runtime role privileges, including table/column access and
dangerous owner/admin memberships. Security-definer functions use a fixed safe
search_path and have PUBLIC execution revoked. The trusted policy owner reads
full authorization metadata to evaluate hidden ancestors; the registry therefore
uses ENABLE RLS without FORCE. The view owner is a different role and has no
RLS bypass. Runtime logins own neither tables nor views.

For each request:

1. The existing OIDC implementation verifies signature, issuer, expiry and audience.
2. A READ ONLY / READ COMMITTED transaction obtains its real backend PID and xid8.
3. The separate broker commits a binding for that transaction and verified identity.
4. Database policy functions resolve its current attributes/grants.
5. Queries read only the protected views.
6. Commit/rollback and bounded cleanup remove the binding. Expired rows are
   cleaned on later binds; stale rows cannot authorize another transaction.

A writable PostgreSQL setting is not an identity source. Old bindings cannot
authorize reused connections or backend PIDs because the full transaction ID
must match. The broker credential and authenticated API remain trusted: a
compromised broker can assert another subject.

Reads use the primary. READ COMMITTED lets the data statement see the broker's
binding and committed revocations at the next statement. An already executing
statement retains its snapshot. This protocol allocates transaction IDs for
reads and does not support a hot-standby reader.

### Hierarchy and metadata lifecycle

Resources have UUIDs independent of idShort/path. Submodel viewer grants cover
their registered descendants. Policy checks actual current SME parents against
the registry and every ancestor up to a Submodel root, with a 32-level bound.
Moving an item without matching metadata fails closed.

Foreign keys remove registrations when physical rows are deleted. A replacement
at the same path receives no automatic access. Production mutation code must
maintain data and security metadata atomically; the MVP provisions metadata
through the fixture only. Element-only shares, groups, lists and Shell-reference
inheritance are outside this slice.

PostgreSQL references:
[row security](https://www.postgresql.org/docs/18/ddl-rowsecurity.html),
[view ownership/security](https://www.postgresql.org/docs/18/sql-createview.html),
[security-definer functions](https://www.postgresql.org/docs/18/sql-createfunction.html).

## Code and possible removal

| Code | Purpose |
|---|---|
| cmd/submodelrepositoryservice/main.go | Dispatches to the opt-in profile |
| cmd/submodelrepositoryservice/database_authorization.go | Opens restricted pools and mounts the profile in the existing server |
| internal/submodelrepository/rlspv/store.go | Transaction-bound identity and role validation |
| internal/submodelrepository/rlspv/queries.go | Protected SQL reads, counts and tree assembly |
| internal/submodelrepository/rlspv/http.go | Submodel/SME URL handling |
| database/patches/1_2_4.sql | Roles, metadata, grants, binding, RLS and views |
| internal/submodelrepository/rlspv/integration_tests | PostgreSQL/OIDC tests and an actual Submodel Repository process test |

There is one new patch, registered in the configuration service; current schema
version is v1.2.4. base.sql and existing patches are unchanged.
Applying it requires CREATEROLE plus normal migration privileges.

Baseline for removal estimates: `89f57f395740fcd0911259f75892c252904a0ab5`.

| Conditional candidate group | Physical production Go lines | Requirement |
|---|---:|---|
| Read authorization/masking/ReBAC union plumbing | 3,748 | Migrate every consumer; replace any retained caller projections |
| Legacy ABAC evaluator/middleware | 2,992 | Retire the old policy language and migrate reads, writes, operations and management |
| Existing ReBAC SQL permission compiler | 250 | Cover every supported relationship/resource kind in database policy |
| **Conditional gross candidate total** | **6,990** | All conditions above |
| **Legacy lines removed by this MVP** | **0** | Other components and legacy mode still need them |

These are whole-file retirement/rewrite candidates, **not net savings**.
Counts include comments, licenses and blank lines; tests/generated grammar are
excluded. Some shared declarations must move rather than disappear.
The current profile has 769 lines in new runtime Go files, seven added entry-point
lines and a 287-line SQL patch. It implements substantially fewer features than
the candidate set, so subtracting its size would be misleading.

Reproduce the per-file inventory and current prototype counts:

```powershell
node examples/BaSyxRLSPVExample/count-candidates.cjs
```

The inventory lists these candidates under internal/common/security:

- authorized_query.go, fragment_filter.go, filter_helpers.go,
  query_filter_clone.go, rebac_grants.go, rebac_effective.go, rebac_middleware.go.
- abac_engine.go, abac_engine_attributes.go, abac_engine_materialization.go,
  abac_engine_methods.go, abac_engine_objects.go, attribute_resolver.go,
  input_eval.go, authorize.go.
- rebac/permissions.go.

Authentication, policy storage/versioning/evidence, sharing/invitations,
ownership lifecycle and audit still need implementations. General AAS QL,
serialization and mixed-purpose persistence files are not counted as deletions.
Security behavior tests should migrate to the database boundary.

## Verification

```powershell
go clean -testcache
go test -v ./internal/submodelrepository/rlspv/integration_tests
go test -v ./internal/submodelrepository/integration_tests
go test ./cmd/submodelrepositoryservice ./internal/common ./internal/basyxconfigurationservice/...
go vet ./internal/submodelrepository/rlspv/... ./cmd/submodelrepositoryservice
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run ./internal/submodelrepository/rlspv/... ./cmd/submodelrepositoryservice
```

The RLS suite creates an isolated PostgreSQL 18 database, runs the production
migration chain and fixture, and exercises signed tokens from an OIDC test issuer.
It also builds and starts **cmd/submodelrepositoryservice**, checks context-path
routing, Submodel/SME reads and hiding, and deliberately supplies an unusable
legacy PostgreSQL connection to prove there is no privileged fallback.

Other checks cover tenant/clearance/grant rules, hidden ancestors, unregistered
items, masking and counts, raw-table/write denial, identity-setting spoofing,
stale/expired bindings, pooling, hierarchy moves and revocation.
RLS_PV_IT_DSN can instead target an already migrated/seeded disposable test
database. Tests modify its fixture and security metadata.
The separate Keycloak realm is an interactive demo fixture; automated
authentication checks use the OIDC test issuer.

Current verification: the complete RLS suite, including the actual repository
process test, passes on PostgreSQL 18. Command/common/configuration tests,
Go vet and the pinned linter pass. The full legacy component suite was attempted
but did not reach its test cases: the local Compose setup first failed on an
imported Kafka certificate path; after a local tooling workaround, its cold
multi-image build exceeded the test setup time limit. A full legacy regression
run remains outstanding.

## Remaining production work

- Controlled mutations with old/new-state and field-change checks; atomic
  resource registration and immutable security metadata.
- Policy administration/activation, audited sharing/revocation and group support.
- Remaining SME types/representations, history, operations, attachments and exports.
- Other BaSyx components and removal of their legacy access paths.
- A stable admitted SQL query profile if arbitrary queries are introduced.
- Paging, response-size budgets and measured query/ancestor-check performance.
- Deployment privilege audits, TLS, credential/broker hardening and operational audit.
- A complete side-channel review; the prototype tests result/value/count hiding,
  not a general timing or privileged-administrator confidentiality guarantee.

### Prepared release note

A real PR number is still required. No invalid placeholder fragment is placed in
.changes/unreleased. When PR creation is authorized, use Changie v1.26.0 and
`changie new` with that number:

- Kind: Added
- Impact: High
- Body: Add an opt-in PostgreSQL-enforced read-only profile to the Submodel
  Repository, including Submodel/SME reads, protected filtering/counts and an example.
- SecurityImpact: Applies mandatory tenant/classification boundaries to attribute
  and viewer grants, with protected views, restricted roles and transaction-bound
  identities. Other service security and legacy mode remain unchanged.
