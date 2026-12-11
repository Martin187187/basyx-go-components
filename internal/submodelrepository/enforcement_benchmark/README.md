# Policy enforcement benchmark

This benchmark sends authenticated HTTP requests to the supplied executable. It checks direct Property reads and identifier pages returned by query POSTs. The width fixture contains one Submodel with a growing number of sibling Properties. The root fixture contains a growing number of Submodels with one Property each. Point reads and writes target the same Property. Identifier pages request the same three IDs. PostgreSQL row counts, expected fields, value presence and a denied actor are checked for every workload. See the [measured results](results.md).

The string Property PATCH workload also verifies the denied and committed database states behind the normal HTTP response.

## Run a comparison

Use Python 3.11+, `pg8000`, `cryptography`, the repository's Go toolchain, and PostgreSQL 18 with `initdb`, `pg_ctl`, `auto_explain` and `pg_trgm`. Protected rehearsal builds also require `pgcrypto`. The benchmark creates and removes a private loopback-only PostgreSQL cluster and a local OIDC issuer on each invocation. Run it as an ordinary OS user. Supply an unused output directory for every run.

The disposable cluster uses UTF-8 with C collation and character classification. Each new result records the actual values in `postgres_text`. Earlier ASCII-only measurements used the encoding selected by `initdb --locale=C`.

From the repository root, build both normal services from the same checkout. Pin the baseline to the release or commit used in deployment. These commands show how to reproduce the measured main baseline.

```sh
work=$(mktemp -d)
mkdir -p "$work/legacy" "$work/legacy-bin" "$work/candidate-bin"
git archive 7218c71854be6ce18b5178b83c9ea4a82e460c82 | tar -xf - -C "$work/legacy"
(cd "$work/legacy" && go build -o "$work/legacy-bin/" ./cmd/basyxconfigurationservice ./cmd/submodelrepositoryservice)
go build -tags basyx_enforcement_rehearsal -o "$work/candidate-bin/" ./cmd/basyxconfigurationservice ./cmd/submodelrepositoryservice ./cmd/policyrecorder
python3 -m venv "$work/tools"
"$work/tools/bin/pip" install pg8000==1.31.6 cryptography==50.0.2
bench=internal/submodelrepository/enforcement_benchmark/run.py
"$work/tools/bin/python" "$bench" --postgres-bin "$(pg_config --bindir)" \
  --source "$work/legacy" --bin-dir "$work/legacy-bin" --revision 7218c718 \
  --engine normal --output "$work/reference-1" --roots 10000,120000,1000000
"$work/tools/bin/python" "$bench" --postgres-bin "$(pg_config --bindir)" \
  --source "$PWD" --bin-dir "$work/candidate-bin" --revision "$(git rev-parse HEAD)" \
  --engine protected --output "$work/candidate-1" --roots 10000,120000,1000000
```

Commit the source for a release measurement or record the complete working-tree patch alongside its revision. The result contains hashes of both binaries and the schema base. For the migrated and protected profiles the configuration service provisions the ordinary schema, the harness inserts the initial dataset, and then the privileged configuration service executes the one-way migration. The actual HTTP service uses a dedicated nonowner login bound to the built-in Submodel Repository scope. The protected profile also provisions a second login without direct table or column access on the business data. The configuration process provisions a fresh signing key and the application binds the verified request to its database transaction. An instrumented replay must show the dedicated login calling the fixed PostgreSQL operation for the selected HTTP route. A second trace on a reused connection checks warm plan behavior. The protected engine defaults to a controller with access to the schema metadata and policy catalog plus fixed procedures. The controller, protected reader, writer, manager and recorder are checked for direct business-table and scoped relationship privileges, including job and history guard state. ReBAC-enabled runs provision a separate scope-bound manager key and assign the viewer grant through the normal public API. Historical broad-control captures used `--control-grants development`. Reproduce them with their recorded revisions. Current standalone binaries require the restricted controller profile when the flag is enabled. The legacy profile uses the fixture administrator. When adding data after the inline-owner migration, bulk fixture inserts pass the known Submodel ID from the same insertion query. Seeding occurs outside timed requests. Each audit fixture size starts on a fresh database so history contains the complete initial state.

For a repeatability study, run two independent legacy controls and one candidate per block. Alternate ordering across at least six blocks, retain the output from each process, and pass each triple to `compare.py` with a separate `--block CONTROL REFERENCE CANDIDATE`. Use `--output new-comparison.json`. The runner records wall and monotonic elapsed time for each process and rejects a rotation if they diverge by more than 1 second or 1% of elapsed time, whichever is greater. The comparison verifies fixture, policy, response, PostgreSQL/platform and sample settings. A protected point read using a subject-only rule or an indexed value-equality profile, or a protected page of three explicitly requested identifiers is ineligible if its warm trace visits more than 128 rows of a core business relation. The benchmark also records unrelated compiled-rule scans, with the same row ceiling for its subject-indexable fixtures. These ceilings catch full scans while allowing the small-fixture plans to use sequential reads. It reports a strict comparison to the legacy ratio of 1.0, p50, p95, p99 and throughput ratios, a nonparametric 95% interval for the median paired ratio, and the largest paired legacy-to-legacy variation in either direction. High control variation prevents a release conclusion even when a metric falls within that variation.

Use `paired.py` to freeze the harness and schedule all six permutations of the two legacy controls and candidate serially. The comparison checks both legacy binary digests, candidate stability across blocks, the exact harness, and workload identity. Each block creates independent clusters. This example uses the source and binaries from the build commands above.

```sh
"$work/tools/bin/python" internal/submodelrepository/enforcement_benchmark/paired.py \
  --postgres-bin "$(pg_config --bindir)" --legacy-source "$work/legacy" --legacy-bin "$work/legacy-bin" \
  --legacy-revision 7218c71854be6ce18b5178b83c9ea4a82e460c82 \
  --candidate-source "$PWD" --candidate-bin "$work/candidate-bin" \
  --candidate-revision "$(git rev-parse HEAD)" --output "$work/paired" -- \
  --operation patch --widths 120000 --roots 120000 --rules 1 \
  --policies visible masked --concurrency 1,8 --samples 64 --warmups 8
```

## Workload options

| Option | Coverage |
| --- | --- |
| `--widths 10,1000,10000,120000` and `--roots 10000,120000,1000000` | Independently vary sibling and root counts. PostgreSQL contains a real SME and typed Property row for every Property. |
| `--policies visible masked conditional viewer overlap` | Read allow, value mask, target idShort condition, scoped viewer grant, and a viewer grant combined with an ABAC value mask. The viewer is granted through the normal HTTP management API before measurement. |
| `--properties-per-root 10` | Combines repository and sibling growth. At 120,000 roots the fixture contains 1.2 million real Properties. |
| `--operation create` | Creates a different Submodel per authorized request. Set `--create-properties 1000` or `10000` to vary submitted document width independently of existing data. Add `--create-shape collection` to submit the Properties inside a Collection. The harness verifies the 201 body, ETag, stored paths, positions, types, values, revisions and duplicate behavior. Supported in the normal or protected writer profile. |
| `--operation collection --collection-children 1` | An ordinary collection GET. Change the number of returned children independently of the unrelated rows. The masked profile hides the first child’s value. The fixture loader uses indexed foreign-key checks during the single bulk insert. Service connections keep their normal PostgreSQL planner settings. |
| `--representation metadata` or `value` | Exercises the public `/$metadata` or `/$value` suffix on Property and collection GETs. The harness checks the entire representation for the same target, identity and policy. |
| `--operation property --representation reference --reference-target Collection.Child1` | Checks the complete public ModelReference, ordered ancestor keys, denial and conditional ETag/304 for a nested Property. Use `--reference-target Reading` for the direct Property or `--reference-target submodel` for a ModelReference to the Submodel itself. |
| `--operation root-metadata --policies visible masked conditional viewer overlap` | Reads the addressed Submodel's `/$metadata` through the public HTTP route. Checks the complete root metadata body, idShort mask, 403 and ETag/304. Each protected trace must visit the root payload and zero child rows. The seed includes a category and language-tagged description. |
| `--operation patch` | String Property value-only PATCH with a 204 empty response. Use `normal` or `protected`, and `visible`, `masked` or `conditional` policies. For a protected rehearsal the harness provisions a separate writer login and key, inspects its raw privileges, and verifies its executed PostgreSQL mutation. |
| `--operation patch --recording audit` | Acknowledged writes create full audit snapshots. The protected profile runs a separate mTLS recorder process. The public process receives the workload client identity. Each successful response must match the committed parent ETag. The harness verifies the stored snapshot count, sibling values, payload and content SHA-256, history-chain links, and the final target value. Use `--extra-target-properties 999` for 1,000 Properties on the addressed Submodel among many single-Property roots. |
| `--operation query-first` or `query-next` | `POST /query/submodels` with `$select:id`, three candidate IDs, a two-item limit and optional continuation cursor. Use `--policies visible conditional viewer` on the normal, migrated or protected profile. Every returned identifier, cursor and result type is checked. For the conditional and scoped-viewer profiles, separate requests also exercise an existing invisible cursor and a missing cursor. The guarded engine must return an identical empty page for each. |
| `--rules 1,10,100` | Grow the rule list, keeping the effective rule last for ABAC-based profiles. |
| `--policies missing-value qualified-missing-value` | Proves absence over all sibling values or one named Property. Prefix each profile with `masked-` for the hidden-value case. Reproduce foreign-root skew with `--widths 1 --roots 1000,10000,120000 --value-bytes 8 --predicate-needle benchmark-value`. |
| `--policies late-present-value qualified-late-present-value --predicate-needle benchmark-value` | The target is the last inserted Submodel on the root axis. Every Submodel has the sought value. The expected HTTP result and visited rows constrain both qualified and unqualified equality. |
| `--policies supplemental-present supplemental-absent` | Select a Submodel by an exact supplemental semantic key or its absence. The wide model owns one reference per generated key. The many-root fixture has one reference per Submodel, with the absent target key present on unrelated roots. Add `--supplemental-skew` to give the addressed root as many supplemental keys as there are Submodels, while every other root carries the competing value. Works for a direct Property GET or a Submodel reference. |
| `--value-bytes 33554432 --value-pattern seeded` | A reproducible low-compressibility 32 MiB string Property. Repeated-character values exercise compressible payloads. These measurements exercise Property serialization. |
| `--service-executable aasenvironmentservice --controller-mode follower` | Measures the composed service’s real point or identifier-page HTTP route. A separate Submodel service publishes the shared policy and provisions scoped viewer grants. The guarded Environment process receives only the read-only policy login, protected reader credential and OIDC trust configuration. Build both service binaries for each implementation. |
| `--controller-mode follower` | Publishes each input policy with a separate, nominated startup publisher and then stops that process. The timed protected reader runs on a read-only follower in the same scope. The migration verifies that its login lacks write access to the policy tables and sequences. |
| `--trace-concurrency 8` | After the serial SQL trace on a separately restarted service, sends a simultaneous verified request per client. Records the number of logged statements and the nested-plan durations for physical connection capability checks. |
| `--parallel-warmups 4` | Sends another four untimed verified requests per worker at each concurrency level before measuring it. By default warm-ups use one worker, so timing of a higher concurrency level includes its initial connection-pool expansion. The two configurations are reported separately. |
| `--resource-requests 32` | Restarts the API and optional recorder after warm timing, then sends verified requests through one client. The harness samples each process separately via `ps` at intervals of at least 10 ms. It records RSS before the first request, highest observed RSS, final RSS and cumulative process CPU delta. Sampling can miss shorter peaks. PostgreSQL memory is excluded. |
| `--restart-samples 6` | Adds separate first-request observations at one client. PostgreSQL and the service restart before each signed request. The report records new postmaster start times, server startup and request durations. When installed, `pg_buffercache` reports resident heap, index and TOAST pages for the core tables after restart, after API startup, and after the request. The operating-system cache is uncontrolled. Warm latency sampling and diagnostic tracing are separate. |
| `--concurrency 1,8,32 --samples 100 --warmups 8` | Concurrent client requests, samples per concurrency and initial warm-ups. Each request opens a client HTTP connection. Client elapsed time ends after the full response body is received. |
| `--operation query-first --named-objects 32 --rules 1 --policies visible` | Measure one authorized named Submodel alongside 31 unrelated concrete selectors. The query requests three identifiers and verifies the visible page and cursor controls. Use the same option with `--operation property` for direct reads. |
| `--operation property --named-objects 32 --named-object-kind referable` | Read the target Property under a policy that names that element in 32 Submodels. Exactly one of the model identifiers matches the requested Submodel. Vary selector count independently of stored model width and root count. |
| `--operation query-first --query-id-short --policies visible conditional viewer` | Apply an exact caller `idShort` condition to the requested identifiers. Compare unrestricted, conditional and viewer-granted access at fixed result size. |
| `--engine prototype --service-executable protected-reader --rules 1 --policies visible masked` | Separate fixed-policy example. Build the executable with `go build -o "$work/candidate-bin/protected-reader" ./examples/BaSyxRLSPVExample/cmd`. It has its own SQL fixture, roles and denied response. |

For a scoped creator workload, use `--operation create --policies creator creator-overlap`. Both authorize a signed user through a group grant on the Submodel repository. The overlap case also grants ABAC CREATE with a value mask. Each run checks the complete POST response, administrative creator, protected duplicate behavior, persisted typed Properties, owner identity and first relationship revision. The two axes independently grow existing sibling Properties and existing root resources. `--create-shape collection --create-properties 100001` separately exercises the size of one submitted document.

The paired report includes a `scaling` section whenever a workload runs at two or more sizes with matching requests, policies, expected responses and sample counts. Within each independent block it divides the candidate's large/small latency growth by the legacy engine's large/small growth. Throughput uses time per request. A ratio above one means the candidate loses more as the fixture grows. The interval uses the same paired median test as the absolute latency report. A single-size cohort gives evidence about latency at that size only. Keep both absolute and growth results in the release decision.

Large CREATE traces stream from the PostgreSQL log. For identical foreign-key checks under the same login, the report stores one plan with its execution count and summed statement duration. Other statements retain individual plans. The run output includes the Python harness files in `harness.tgz` and their hashes in `results.json`. Each workload records normalized expected-response SHA-256, status checks, individual request durations, percentiles, throughput and real SQL plans with actual rows, loops, buffers and WAL. Plans come from an additional request (two, including a reused connection, for a protected operation) after reconnecting with PostgreSQL `auto_explain` enabled. Diagnostic tracing stays off during latency measurements. Keep the JSON evidence when archiving results. The temporary PostgreSQL cluster and local tokens expire with the run.

## Direct Submodel DELETE

`submodel_delete.py` times the ordinary repository route under a resource-dependent DELETE rule and a direct owner grant. The DELETE rule masks Property values on reads. The test checks a denied subject, a stale validator, successful removal, the retained HTTP revision, and the number of unrelated rows left in the database. The protected fixture adds a second scope with its own grants and invitation, including an owner denied by the deleting service.

Use the binary directories from the build commands above, giving each engine its matching source checkout. The default fixture has 120,001 independent Submodels or 120,001 Properties in one Submodel. `--grants` independently sets the number of additional grants to delete from each scope. Seeding and verification are outside the measured HTTP duration.

```sh
bench=internal/submodelrepository/enforcement_benchmark/submodel_delete.py
"$work/tools/bin/python" "$bench" --postgres-bin "$(pg_config --bindir)" \
  --source "$work/legacy" --bin-dir "$work/legacy-bin" --engine normal --output "$work/delete-legacy"
"$work/tools/bin/python" "$bench" --postgres-bin "$(pg_config --bindir)" \
  --source "$PWD" --bin-dir "$work/candidate-bin" --engine protected --output "$work/delete-protected"
```

Add `--trace-sparse --axis roots` to a separate DELETE run to save per-request PostgreSQL plans and the number of unrelated rows visited. Instrumented samples measure query work and carry tracing overhead.

## DPP product-ID search

Build the regular `dppapiservice` and `basyxconfigurationservice` binaries from the same legacy revision. Run the search benchmark from this directory. It uses a fresh loopback PostgreSQL instance and a local OIDC issuer. Each real HTTP response and the database row counts are checked before results are accepted.

```sh
python3 dpp_search.py --source "$LEGACY_SOURCE" --bin-dir "$LEGACY_BIN" \
  --revision "$LEGACY_REVISION" --postgres-bin "$PG_BIN" --output "$DPP_RESULTS" \
  --sizes 10,120000 --samples 32 --concurrency 1,8
```

For a protected comparison, build both candidate executables with the rehearsal tag. The harness runs the one-way configuration-service migration on each disposable database and starts DPP with a scoped control login and a dedicated reader. Each traced first and next page must call the signed product-ID lookup as that reader. Varying the number of roots and varying the number of sibling Properties are separate workloads. The first page, exclusive-cursor page, duplicate results, missing products and denial controls are checked against the same expectations in each engine.

```sh
python3 paired.py --workload-service dpp --blocks 6 --output "$DPP_PAIRED" \
  --postgres-bin "$PG_BIN" --legacy-source "$LEGACY_SOURCE" --legacy-bin "$LEGACY_BIN" \
  --legacy-revision "$LEGACY_REVISION" --candidate-source "$CANDIDATE_SOURCE" \
  --candidate-bin "$CANDIDATE_BIN" --candidate-revision "$CANDIDATE_REVISION" -- \
  --profiles visible value element --sizes 10,120000 --samples 32 --concurrency 1,8
```

For the single-product GET, use the same commands with `--operation single-product --profiles visible value element viewer overlap admin shell metadata`. Each timed request checks the HTTP status, ETag absence and complete JSON response for compressed and full representations. Error comparisons validate the timestamp and match the remaining fields. The target has seven scalar headers including a date-time with six fractional digits. The value policy hides the economic operator. The element policy suppresses the identifier. Viewer and administrator cases can read both the shell and its metadata. Shell-only and metadata-only grants exercise the two distinct public 404 responses. In the overlap case a metadata grant restores a value hidden by the matching rule.

The roots axis grows the number of indexed passports. The width axis grows the sibling Properties of a neighboring passport whose data the requested GET should never visit. Use `--target-fields 120000` to add 120,000 distinct string Properties to the requested passport on either axis. Compression returns 120,007 fields for the visible profile. The full response adds the empty `elements` array. The value policy also removes the first custom field. Each request compares every returned key and value, records the response byte count and canonical response checksum, and verifies the absence of an ETag. Restricted SQL traces distinguish reading the target’s fields from scanning unrelated passports. Nested DPP content remains a separate release gate.

For a long-running functional comparison, `--verify-only --single-timeout-seconds 1800` checks the same responses without recording latency samples. The guarded process also records its SQL plans. Timed runs use a 30-second client deadline by default. A run with a different deadline has its own request fingerprint.

Both controls use the pinned legacy binaries. The comparison rejects different requests, policy files, fixture counts, expected responses, harness revisions or environment fingerprints. A protected trace visiting over 128 rows of a business relation for this bounded lookup blocks its comparison. Each timing verdict identifies its axis, dataset size, policy, page, concurrency and metric.

Use `--profiles viewer overlap admin` for a grant on one shell, a shell grant combined with a matched ABAC value mask, and an AAS repository administrator. The fixture owner seeds these grants outside timed requests. The ordinary service runs under its scoped credentials throughout measurement. For Submodel `/$path`, use `--operation collection --representation path --policies visible masked-collection-path`. The latter profile hides the addressed Collection's value. Each engine has a separate expected list for that approved behavior change. Comparing latency on those different bodies as a performance improvement would be invalid.

## Direct DPP passport read

Use `--specification-ids 120000` for a metadata-only passport containing one ordered `contentSpecificationIds` List with 120,000 string Properties. Each paired response checks the exact array in descending identifier order. The results record both the number of array entries and the response bytes. Use the `specification_mask` profile to hide the entire List under the existing value filter. The protected trace verifies one Property per returned entry and rejects reads of hidden members. It also checks that selecting the seven remaining root Properties uses bounded lookups. Run this cohort separately from `--target-fields`, which measures distinct top-level Property names.

Use the single-product command with `--operation passport` to benchmark `GET /v1/dpps/{dppId}`. The fixture makes the stored shell and passport identifiers agree and assigns deterministic shell and metadata revisions. Each eligible response checks the body, the two-part composite/representation ETag, and an empty 304 for a subsequent conditional GET. With only a metadata grant the direct route returns 403. With only a shell grant it returns 404. The protected trace must show the exact scope-bound read or its earlier signed admission denial. The roots, neighboring width and actual returned-field controls are shared with the single-product workload.

## Increasing the number of submitted Properties

Use the paired command above with `--workload-service bulk-create` before the workload delimiter and `-- --sizes 1000,10000,100001 --samples 2 --request-timeout 30` after the paired options. Each service handles two successful small POSTs with two and ten Properties before the measured requests. One cohort submits top-level Properties and the other places them inside a Collection. Each shape starts with its own database containing one ten-Property Submodel. `--seed-properties 10000` tests the same requests after seeding and analyzing a larger existing Submodel. The false read filter remains in the policy for the whole run.

Choose a policy with `--policy visible|masked|conditional|creator|creator-overlap` and independently vary its rule count with `--rules`. The conditional control must reject an authenticated request whose proposed idShort is blocked. The creator profiles issue signed OIDC group claims and verify each new owner and its first relationship revision. On the protected engine the fixture also grants a different group CREATE only in an independent scope, checks its request receives 403, and confirms that none of the new owners or relationship revisions appear in that scope.

Each successful POST must return HTTP 201 and the complete submitted tree. Independent database queries verify the ETag against the stored Submodel revision and check every Property’s typed value, position and parent path. A separate small POST records the restricted writer’s PostgreSQL plan after timing. At two samples per size per process, the per-process p95 and p99 are the larger observation. Six rotated blocks supply independent process comparisons. Override `--shapes` with `flat` or `collection` to reproduce a single cohort. For the archived bulk CREATE comparison, `enforcement-overlay/changes.json` in the candidate source archive lists the files to remove from a fresh checkout of its recorded legacy commit and the changed files to overlay. Verify the resulting sources against `enforcement-overlay/inputs.json`, then build both candidate executables with the rehearsal tag above.

For a growth comparison with an identical initial database at both input sizes, run the two sizes as independent processes in each rotating A/A/B block. Each invocation verifies the submitted representation, typed values, positions and stored revision. Supplying a previous candidate adds an adjacent comparison with that build while retaining both legacy controls.

```sh
python3 interleaved_create.py --output "$OUTPUT" --postgres-bin "$PG_BIN" \
  --legacy "$LEGACY_SOURCE" "$LEGACY_BIN" "$LEGACY_REVISION" \
  --candidate "$CANDIDATE_SOURCE" "$CANDIDATE_BIN" "$CANDIDATE_REVISION" \
  --sizes 1000,100001 --seed-properties 10000 --samples 2 --blocks 6
```

Add `--previous SOURCE BIN REVISION` to test a second experimental build in the same blocks. The scaling check measures added microseconds per verified Property. Within each block, subtract the small-request latency from the large-request latency and divide by the increase in verified Properties per request. Do this separately for p50, p95 and p99. Subtract the matched legacy slope from the candidate slope. The comparison passes when the upper bound of that paired median difference is at most zero. Independent absolute checks compare p50, p95, p99 and throughput against legacy at each size. Relative percentage growth is descriptive.

`comparison.json` includes the signed slope differences, their uncertainty, legacy A/A observations and direct comparisons between the two experimental builds when present. Six independent blocks are the minimum for the two-sided sign-test median intervals. With two POSTs per process, the nearest-rank p50 is the smaller observation and both tail percentiles are the larger. `host.json` records process order, effective concurrency, times and load. Run each concurrency in a separate output directory. Set `--concurrency 4 --samples 24` for a four-client cohort. The default is one client, and each arm must have at least one sample per client. `commands.json` and each arm’s `results.json` also record concurrency.

To recalculate from existing per-size directories containing completed arm reports or archived `block*-*.json.gz` files, run the following command. The analysis verifies inputs, durable row counts, shared response hashes and legacy controls before comparing time.

```sh
python3 create_cost.py --inputs "$SMALL_RESULTS" "$LARGE_RESULTS" \
  --sizes 1000,100001 --output "$COST_REPORT"
```

For the 1,000-Property nested CREATE tail, run two independent rotations. In each process the first full-size batch follows the two tiny warm-ups. Four additional full-size batches warm the same service and connection pool. Each process then contributes 256 timed responses at the selected concurrency. All three groups have independent response, ETag and persisted-Property checks. Warm-up durations are retained outside the comparison. Each candidate or legacy arm has a freshly populated database.

```sh
for clients in 1 4; do
  python3 paired.py --workload-service bulk-create --blocks 6 --output "$OUTPUT_PARENT/c$clients" \
    --postgres-bin "$PG_BIN" --legacy-source "$LEGACY_SOURCE" --legacy-bin "$LEGACY_BIN" \
    --legacy-revision "$LEGACY_REVISION" --candidate-source "$CANDIDATE_SOURCE" \
    --candidate-bin "$CANDIDATE_BIN" --candidate-revision "$CANDIDATE_REVISION" -- \
    --sizes 1000 --shapes collection --policy masked --seed-properties 10000 \
    --samples 256 --concurrency "$clients" --at-size-warmup-batches 4
done
```

## Shell Submodel-reference pages

The `mixed` profile permits reference A through its list and reference B through its keys. The guarded page should return those two references in order. The `split-hidden` profile permits no complete path and should return an empty page without a cursor. The pinned control retains its historical behavior.

`shell_reference_page.py` drives the ordinary AAS Environment HTTP API. The protected process uses a read-only policy login and a separate scoped reader. A nominated publisher imports the same source policy before measurement. The harness verifies raw business-table access is unavailable, the exact page and continuation, the same-ETag empty 304 response, and an ungranted caller’s 403. Nested PostgreSQL plans record work under the payload credential. On fixtures above 100,000 rows, the harness requires zero reference, key and payload rows examined for a fully hidden result. The one-item positive and continuation controls allow up to 32 examined rows per relation, including authorization and canonical-shape checks.

The width fixture places 120,001 references on one Shell. The roots fixture creates 120,001 Shells and puts four references on the addressed Shell. Two permitted references appear near the end. Another permitted value occurs on about half the unrelated Shells. The protected workloads exercise full visibility, a sparse matched page and its continuation, a fully hidden page, a whole-Shell key predicate, and a matched key shared with unrelated Shells. The unfiltered workload is available on both engines. Filtered results exercise the approved page behavior change and are reported separately.

From this directory, pass an unused output directory for each run. Each binary directory must contain `aasenvironmentservice`, `submodelrepositoryservice` and `basyxconfigurationservice` built from its corresponding source tree.

```sh
python3 shell_reference_page.py --engine legacy --source "$legacy_source" --bin-dir "$legacy_bin" \
  --postgres-bin "$pg_bin" --axis width roots --size 120001 --samples 24 --concurrency 1 8 --output "$legacy_output"
python3 shell_reference_page.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis width roots --size 120001 --samples 24 --concurrency 1 8 --output "$candidate_output"
```

## Shell asset information

`shell_asset_information.py` measures the normal Environment asset-information GET with genuine semantic, external-subject and supplemental references on each specific asset ID. The roots fixture keeps four decorated IDs on the addressed Shell. The width fixture puts every ID on one Shell. Each engine runs the same visible, hidden and overlapping grants. For the overlap cases, the protected reader omits the external subject unless one rule permits its full path. The restored profile adds such a rule. The harness verifies every returned reference and its order, conditional requests, a caller with no grant, and restricted login access to the underlying data tables.

Run from this directory with the binary and source directories described above. Set an unused output directory per run. Use the same command against each engine, changing `--engine`, `--source`, `--bin-dir` and `--output` together.

```sh
python3 shell_asset_information.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis roots --size 120001 --samples 8 --concurrency 1 4 --output "$roots_output"
python3 shell_asset_information.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis width --size 120001 --profile hidden --samples 8 --concurrency 1 4 --output "$hidden_output"
python3 shell_asset_information.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis width --size 1024 --samples 8 --concurrency 1 4 --output "$visible_output"
```

Nested PostgreSQL plans verify that four decorated IDs stay bounded as unrelated Shells grow, and that fully hiding a large list skips its underlying relations. The wide visible case records the fixed SQL operation and exact response size. Multi-profile wide runs record the fixed operation without per-key nested traces. With only the visible profile and at least 1,024 IDs, the runner records nested statements taking at least 2 ms. A response above the established 16 MiB buffer streams without an ETag and is checked in full against the expected JSON.

## Global Submodel Descriptor reads

Run `submodel_descriptor.py` with the same `--source`, `--bin-dir`, `--postgres-bin`, `--output` and `--engine legacy|protected` options as the Shell benchmarks. `--size 120001 --axis roots width --profile visible hidden conditional` grows independently owned descriptors or endpoints on one descriptor. The conditional case looks up the last href while masking the endpoint list. The suite compares complete typed responses and conditional requests. It captures nested plans for bounded reads and the top-level signed call when all endpoints are returned.

## Global Submodel Descriptor identifier queries

Run `submodel_descriptor_identifiers.py` with the same service, database and output arguments as the point-read benchmark. Use `--size 120001 --axis roots width --samples 24 --concurrency 1 4` on each engine. Roots and endpoint width are seeded independently. Cases cover the first page, continuation, readable cursor outside the selected IDs, idShort and a policy matching the last href. The harness verifies each returned ID and cursor. Plans from the restricted login must visit at most 32 rows per measured relation and zero descriptor payloads.

## Shell identifier queries

`shell_identifier_page.py` compares the normal AAS Environment `POST /query/shells` on a fixed set of independently readable identifiers. It checks ordered first and continuation pages, a readable cursor outside the selected set, an exact idShort condition, a policy requiring a global asset ID and a caller with no grant. The roots axis grows the AAS catalog. The width axis grows specific asset IDs on the returned Shell. Protected traces must use the scoped payload login and visit at most 32 root or asset-information rows, with zero Shell payload or specific asset rows. Run once per engine using the corresponding binary and source directories.

```sh
python3 shell_identifier_page.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis width roots --size 120001 --samples 8 --concurrency 1 4 --output "$candidate_output"
```

## Shell reference lists

`shell_reference_list.py` exercises the normal AAS Environment `GET /shells/$reference`. It checks ordered ModelReference bodies, continuation, readable anchors outside an idShort selection, a specific asset selector, a rule on the global asset ID and denial of a caller with no grant. Its roots axis grows the Shell catalog. Its width axis stores the asset IDs on one Shell. It saves the nested query plans with each case and checks the protected login's table privileges.

```sh
python3 shell_reference_list.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis roots width --size 120001 --samples 8 --concurrency 1 4 --output "$candidate_output"
```


## Concept Description reads and writes

Run `concept_description_identifiers.py`, `concept_point.py` or `concept_create.py` with the same source, binary, PostgreSQL and output options as the Shell benchmarks. With `--size 120001 --axis roots width`, the identifier benchmark checks indexed rows and access to TOAST storage, the point benchmark compares complete visible and masked documents and their validators, and the CREATE benchmark verifies every returned and committed reference. CREATE accepts `--profile claim field many`; the last profile installs 1,000 rules. Each timed and warm-up POST gets a fresh identifier. Run legacy and protected in separate output directories and compare like-for-like profiles and concurrency levels.

The collection workload exercises ordinary `GET /concept-descriptions` through the AAS Environment and standalone Concept Description Repository. The roots axis grows the number of records. The width axis grows one record’s ordered `isCaseOf` references. A one-item page includes the wide record only as its continuation, then a later request returns it. The fixture checks the complete response, cursor and validator, and counts any access to separately stored payload blocks during the continuation-only case. Add `--dense-references` to assign a shared reference to unrelated records, `--extra-rules 997` for a 1,000-rule policy, or `--trace-db` to retain execution plans.

```sh
python3 concept_collection.py --engine protected --source "$candidate_source" --bin-dir "$candidate_bin" \
  --postgres-bin "$pg_bin" --service conceptdescriptionrepositoryservice --axis roots width --size 120001 \
  --dense-references --trace-db --samples 8 --concurrency 1 4 --output "$candidate_output"
```

Run the same arguments with the pinned legacy binary, source and a fresh output directory. Set `--service aasenvironmentservice` to exercise the composed route.

Use `paired.py --workload-service concept-document-query` to rotate the two legacy controls and the protected full-document POST query. After the separator, pass `--service conceptdescriptionrepositoryservice --axis roots --size 120001 --samples 96 --concurrency 1 8`. Repeat at a smaller catalog size with the same page size and concurrency. The cases cover selective and common `idShort` conditions, policy-masked names, and a response filter with unchanged page membership and cursor. The comparison requires matching policy, request, complete document, wire size and returned count. Run `concept_collection.py --document-query --trace-db` separately to inspect the restricted query plan.

## Shell descriptor identifier pages

Run `shell_descriptor_identifiers.py` with the same pinned and rehearsal binaries and PostgreSQL arguments as the Shell identifier workload. Pass `--axis roots width --size 120001` to compare a catalog of 120,001 Shell descriptors with one descriptor containing 120,001 embedded Submodel descriptors. Each request traverses the ordinary Environment route, signs the exact finite query and checks the complete result and cursor. The cases cover first, next and independently readable external anchors, an idShort equality, a global asset ID policy, and a hidden idShort both with and without a caller predicate. Nested plans check that the protected path reads neither embedded descriptor rows, endpoint rows nor descriptor payloads.

Use `--external-subject keys --axis roots width --size 120001` for policies with one positive equality on `$aasdesc#specificAssetIds[].externalSubjectId.keys[].value`. The catalog has one specific asset per descriptor, with a second key on the last one. The width fixture puts 120,001 keys on a single specific asset. Run `--external-subject assets --axis width --size 120001` in a fresh output directory for 120,001 specific assets on one descriptor, each with a single key. The three policies search for a common value, a rare value on the final key, and an absent value. Results include actual rows examined in the asset and external-key plans, alongside verified fixture counts. Seven cases require identical responses across engines. One case records the approved cursor difference when the caller can read the later results but cannot read the supplied anchor.

Add `--peer-skew --axis width` with each external-subject layout to populate two independently wide owners. Every key on one descriptor matches the common policy value and none matches on the other. The benchmark checks each owner separately, both together, the rare key at the end of the nonmatching owner and the cursor cases. Each run retains the normal HTTP samples and a second verified request with PostgreSQL execution plans. The per-statement and per-node diagnostics show rows, loops, discarded rows, index searches and buffer hits. The PostgreSQL counters for rows returned and removed are averages per loop. Buffer counts include child operations.

Use `--peer-skew --external-subject assets --interleave-assets --axis width` to alternate the two wide owners' physical asset IDs. This tests query plans that use an owner's minimum and maximum asset IDs to narrow the key search.

`concept_delete.py` accepts the same profile and workload options as `concept_create.py`. It seeds a distinct target for each measured deletion, verifies its stored references, exercises failed and successful preconditions, and checks committed removal and retained revisions.

### Full Submodel pages

`submodel_full_list.py` calls the ordinary `GET /submodels` with `level=deep`. Use `--axis roots` to change the number of stored Submodels with one Property each, or `--axis width` to change the number of Properties on one of four Submodels. Use `--value-bytes` to vary each string value at fixed counts. Use `--limits 1 8 32` to vary returned rows within a single fixture. Each profile verifies complete ordered documents, masked values, the lookahead cursor and subsequent public response hashes. Results include actual returned roots, elements and bytes, stored dimensions, latency and throughput. Run the same cells on both public service binaries and compare equal responses before evaluating performance. The source and engine digests travel with each report.

Use `--profile field root-mask dates viewer` for a policy-selected idShort, a masked root name, inclusive created-or-updated cutoffs and a grant on one Submodel. `--mixed-leaves --extent withBlobValue` adds a Blob, a File, a Capability, two-sided and one-sided Ranges, translations and references to the second returned Submodel and verifies each field. Use `--service aasenvironmentservice` for the Environment route. Use `--representation metadata` or `--representation value` to validate those collection responses. Use `--level core` for top-level values and `--sizes 8 1000 120001` to provision three fresh fixtures per arm. Diagnostic runs accept `--trace-db --trace-after 5` to capture a separate verified read after repeated execution. The recorded plan contains node counts and parameter markers. Raw SQL and parameter values are excluded.

Rotate two independent legacy controls and the candidate using the same fixture and service settings. Each timed request checks the wire digest. The comparison checks the policy, request, returned counts, bytes, host, PostgreSQL version and executable identities before calculating latency and throughput ratios. For the width axis, `marginal_read_cost` reports the increase in p50, p95 and p99 latency per additional stored Property or Range. It compares identical requests and policies at two sizes. Each engine must return the expected bytes at each size, including when a visible response grows. The interval uses paired differences against legacy. Absolute latency and throughput at each size remain separate release checks.

Add `--trace-node-timing` with `--trace-db` to capture PostgreSQL node timings and nested guarded statements on the separate diagnostic request. Per-loop timing and loop count are recorded together. Timed HTTP samples run before instrumentation is enabled.

Both paired runners track monotonic and wall-clock elapsed time for every arm. When the clocks disagree, the runner excludes the entire block and retries its original order, up to two times by default. Keep the discarded logs and timing receipts with the results. Only a complete, clock-consistent block contributes to p50, p95, p99, throughput and marginal-cost comparisons.

When `paired.py` stops after exhausting its retries, use the same archived harness, binaries, host and workload with a fresh `--output` to recover the remaining blocks. For example, `--blocks 6 --start-block 6` repeats the sixth block with the original order of candidate, legacy reference and legacy control. Pass the original clock-consistent blocks and the recovered block to `compare.py`, one `--block CONTROL REFERENCE CANDIDATE` per accepted triple, using the respective `results.json` paths. Check the original and recovery `host.json` receipts before including a triple.

For a same-host topology, use `--replicas 3 --service-cores 2 --connections-per-pool 12 --keepalive` and record multiple client counts with `--concurrency`. Each instance shares the seeded database and policy scope. The runner verifies the full response on every instance and assigns connected clients round-robin. Keep-alive retains one HTTP connection per client across pages in the same policy profile and avoids microbenchmark exhaustion of local TCP ports. The report lists timed requests per instance, including zero when fewer retained clients than replicas took part. The comparison checks the same distribution in every arm. Each arm's timestamps in `host.json` allow comparison with other jobs' wall-clock intervals. The service connection limit applies to each database pool. Guarded services can use separate control and payload pools. Compare equal topology and connection settings. These runs measure local contention and process scaling. Distributed deployment still requires separate traffic generators and hosts.

For the returned-count sweep, hold `--axis roots --sizes 120001` constant and pass `--limits 1 32 256 1000`. Use `--continuation-start 1001` to evaluate growth from a fixed cursor, or `--late-cursor` for a full page near the end of the identifier order. The comparison reports added latency per Submodel when the stored fixture, policy, request parameters other than `limit`, and connection settings match and every requested result was returned. Earlier reports without that request fingerprint can still be compared at each individual size. For the stored-count sweep, keep `--limits 1` and vary `--sizes` instead. Keep the two sweeps separate from the width comparison below.

For a complete 120,001-Submodel response, pass `--pagination-max-limit 120001 --limits 1 1000 120001`. The harness sets the public pagination limit on every service instance and records it in the comparison. The production default remains 1,000.

```sh
python3 paired.py --workload-service full-submodel-page --blocks 6 --output "$FULL_PAGE_RESULTS" \
  --postgres-bin "$PG_BIN" --legacy-source "$LEGACY_SOURCE" --legacy-bin "$LEGACY_BIN" \
  --legacy-revision "$LEGACY_REVISION" --candidate-source "$CANDIDATE_SOURCE" \
  --candidate-bin "$CANDIDATE_BIN" --candidate-revision "$CANDIDATE_REVISION" -- \
  --axis width --sizes 8 1000 120001 --layout collection --limits 1 --profile visible masked --concurrency 1 4 --samples 24
```

### Replay a full Submodel workload across hosts

Use `distributed_page.py` from each load generator against an already provisioned qualification deployment. Seed the same Submodels and Properties and publish the same policy for each arm. Supply the row of a successful local `submodel_full_list.py` report and its exact request path. The replayer checks that path against the archived request hash, checks an unauthorized actor on every replica, and verifies the archived byte count, response hash and ETag on every successful response.

Give generators for the same arm a shared future UTC start and the same deployment identifier, fixture and replica order. Record the service and database hosts, CPU, pool settings, provisioned row counts and clock synchronization with the run. Use the same capacity specification file, offered rate and per-generator in-flight limits in each arm. Record the build identity separately so the comparison verifies both legacy controls use the same build. The replica URLs can include the service context path.

```sh
bench=internal/submodelrepository/enforcement_benchmark/distributed_page.py
python3 "$bench" replay --archive "$VERIFIED_REPORT" --row "$ROW" --path "$PAGE_PATH" \
  --replica "$REPLICA_A" --replica "$REPLICA_B" --token-file "$READER_TOKEN" \
  --denied-token-file "$DENIED_TOKEN" --start "$START_UTC" --seconds 60 --rate 250 \
  --in-flight 64 --arm "$ARM" --generator "$GENERATOR" --deployment "$DEPLOYMENT" \
  --topology "$CAPACITY_SPEC" --build-id "$BUILD_ID" --output "$GENERATOR_REPORT"
python3 "$bench" merge generator-1.json generator-2.json --output arm.json
python3 "$bench" compare --block legacy-control.json legacy-reference.json protected.json \
  --output comparison.json
```

The replayer schedules a fixed offered rate. It records missed generator slots, in-flight saturation, request errors and mismatched responses separately. The merged report pools raw successful latencies before computing p50, p95 and p99 and counts verified responses that completed inside the offered-load window. Repeat `--block` for every independently provisioned rotation. The comparator rejects overlapping windows and changed fixtures, load or capacity. It retains response failures in each arm and excludes incomplete-response blocks from the latency ratio. Use at least six matched blocks before deciding parity. Run the fixed-result, width and returned-count sweeps separately and repeat at matched core and replica budgets. A same-host rehearsal verifies the tool and provides local evidence. Distributed release evidence requires the deployment and PostgreSQL measurements described in the [qualification plan](../../../docu/security/POLICY_ENFORCEMENT_REFACTOR_PLAN.md#distributed-production-qualification).

Use `scaling` to pair two sizes within each block. Select `stored` for stored Submodels with a fixed result, `width` for Properties in one Submodel or `returned` for full Submodels returned from a fixed cursor and fixture. The command keeps each size's absolute p50, p95, p99 and throughput comparison. It also reports added latency and reciprocal verified throughput per additional unit. Repeat the lower and upper arguments in the same block order.

```sh
python3 "$bench" scaling --axis width \
  --lower-block small/control.json small/reference.json small/protected.json \
  --upper-block wide/control.json wide/reference.json wide/protected.json \
  --output width-scaling.json
```

Use `load-sweep` to compare at least two offered rates against the same fixture and deployment capacity. Keep the ratio of load assigned to the generators, the service build in each arm, and the per-generator in-flight limits and timeouts fixed. Supply the same number of independent blocks at each rate. The report retains the paired latency and throughput comparisons at each step, the verified throughput in each block, and the highest observed offered rate at which every scheduled request matched in every block for that arm.

```sh
python3 "$bench" load-sweep \
  --block rate-500/control.json rate-500/reference.json rate-500/protected.json \
  --block rate-1000/control.json rate-1000/reference.json rate-1000/protected.json \
  --output load-sweep.json
```

### Inspect archived p99 samples

`pooled_p99.py` reads completed block results and performs no benchmark requests.
Pass every accepted block as a control, legacy reference and candidate triple.
It accepts result directories, JSON and gzip files. Use the complete
clock-consistent arms from the original comparison. For CREATE directories,
run the analysis separately for each input size.

```sh
python3 pooled_p99.py --block "$RUN/block0-control" "$RUN/block0-reference" "$RUN/block0-candidate" \
  --block "$RUN/block1-control" "$RUN/block1-reference" "$RUN/block1-candidate" \
  --output "$RUN/pooled-p99.json"
```

The report shows the original paired block p99 verdict and flags when per-block
p99 is the maximum. The separately pooled results show sample count, nearest
rank, per-engine latency and both A/B and A/A ratios for each exact workload.
Pooled p99 is supplemental evidence. Use the paired block comparisons for the
release gate.

### Named Submodel value updates

`submodel_value_batch.py` calls the ordinary `PATCH /submodels/{id}/$value` and verifies the stored string values, untouched sibling, authorization failure and stale validator. Run it on both engines and compare the storage digest for each cell. The protected writer must use the signed database operation. The policy includes a false value filter, and the fixture verifies that the submitted value still changes.

Use `--axis roots width --size 120001 --members 1` to vary storage while keeping the update small. Use `--axis width --size 120001` with `--members 1001` and `--members 120001` in separate runs to vary submitted values while keeping storage fixed. `--policy conditional --additional-rules 998` selects the named Submodel under 1,000 rules. Use `--service aasenvironmentservice` for the alternative public entry point and `--trace-db` for a separate bounded-write plan. Tune `--samples`, `--concurrency` and `--warmups` for the required evidence.

### Profile finite identifier admission

Build `basyxconfigurationservice`, `aasenvironmentservice` and `submodelrepositoryservice` from each supplied source. The guarded builds use the `basyx_enforcement_rehearsal` tag. The runner seeds separate PostgreSQL databases, publishes each policy, warms three live API processes, checks the ungranted identity and runs all six service orderings at each concurrency. Each response is compared with the expected identifier page.

```sh
python3 identifier_admission.py \
  --reference-source "$legacy_src" --reference-bin "$legacy_bin" \
  --guarded-source "$guarded_src" --guarded-bin "$guarded_bin" \
  --candidate-source "$candidate_src" --candidate-bin "$candidate_bin" \
  --postgres-bin "$pg_bin" --axis roots --size 8 --rules 1 1000 \
  --concurrency 1 8 --samples 48 --output "$new_directory"
```

For two independent guarded controls, supply the incumbent sources/binaries as both reference and guarded, and select `--reference-engine protected`. Run `--families shell-descriptors --axis roots --size 120001` and `--axis width --size 120001` separately to grow the root catalog and embedded children. The Go security package benchmarks `BenchmarkFiniteIdentifierAdmission` and `BenchmarkFiniteIdentifierRuleDistributions` report construction and evaluation allocations for selective subjects, wildcard rules and many matching rules.

## Conditional DPP facility PATCH

Run `paired.py --workload-service dpp-patch` with the legacy and candidate source, binary, revision and PostgreSQL paths used for other A/A/B comparisons. Pass `-- --sizes 10,120000 --samples 48 --concurrency 1,4,8 --services 2 --profiles visible masked` to the workload.

Each worker owns one initially identical eight-field passport created through the public POST. It sends its latest composite If-Match validator on each PATCH, changes one existing facility, then verifies the complete committed representation through an independent authorized GET. The masked editor receives the same response as the legacy mixed READ+UPDATE rule. The reviewer sees the new stored facility. The harness checks the full header, last-update progression, write and representation validators, denials, scoped writer identity and PostgreSQL plans. The two axes grow unrelated root or sibling data. The work per submitted PATCH stays at one field.

The default report records complete pairs per second and both service latencies. The paired comparator reports median and p95 for PATCH and GET separately, in addition to pair throughput and latency. Each candidate database also runs a separate, untimed same-passport conditional race across two policy scopes after its timing cases. Add `--retry-statistics` for a separate diagnostic run. This requires PostgreSQL's `pg_stat_statements` extension and records confirmed serialization aborts and time spent in advisory reservation statements. A workload that actually changes 120,000 submitted fields remains open. [Benchmark source](dpp_patch.py)

For a separate connection diagnostic, add `--retry-statistics` and compare the ordinary warm-up with `--burst-warmups 8` or `--pool-limit 2` on both services. The report records distinct pooled connection validations, successful writes and lock waits exceeding 5 ms, alongside the first and later PATCH latencies. Keep these controls separate from the default release timing inputs.


### Compound DPP content PATCH

Run `dpp_compound_patch.py` with `--engine legacy` or `--engine protected`, `--source`, `--bin-dir`, `--revision`, `--postgres-bin` and a distinct `--output` directory. The ordinary PATCH changes every requested field in an existing selected Submodel. The fixture verifies the complete success body, a separate GET, retained sentinel, hidden/denied requests and committed member revisions. Add `--scope-control` to exercise the same authenticated user under a second, read-only policy on the same database.

### Dated DPP reads

The dated DPP comparison uses [dpp_history.py](dpp_history.py). Pass the pinned legacy checkout and binaries with `--legacy-source` and `--legacy-bin`, and the protected checkout and rehearsal binaries with `--source` and `--bin-dir`. Supply `--postgres-bin` and a unique `--output` directory. The driver creates a passport and writes a real history delta through the legacy HTTP service. It clones the database and migrates the copy so both arms read identical snapshots. It compares compressed and full response bytes and checks the absence of an ETag. Each arm discards the first request for each representation and version. Use `--blocks` to alternate which service runs first.

Use `--size 120000` for 120,001 Properties including the retained sentinel. Use `--background-history 120000 --size 1000` to grow unrelated Shell and Submodel history independently of the addressed passport. Vary `--edits` and `--decoys` to change the delta and policy workload. Use `--policy overlap` to add a matching field-filtered rule alongside the unrestricted read. Set `--runs` and `--concurrency` to control the request load. The driver reports raw timings, p50 and throughput for each arm. It reports p95 from 20 requests and p99 from 100 requests. The release gate requires independent trials.

Use `--seed history` to scale the historical snapshot directly from a small passport written through HTTP. The driver stores an expanded checkpoint and a linked delta with the repository’s payload, content and row hashes. This measures dated reads independently of the cost of the old audited POST. Use `--shape collection` with that seed to place the generated Properties inside one archived Collection. Keep the seed and shape consistent at both widths when comparing scaling.

Use `--parallel-warmups 2` to send two additional untimed requests per worker at each measurement block. Compare this with the default single warm-up per case to report initial concurrent requests and runs with a warm connection pool.

### Shell DELETE

Run [shell_delete.py](shell_delete.py) with `--engine legacy` or `--engine protected`, the corresponding source and binary paths, `--postgres-bin`, and a separate output directory. Set `--service` to AAS Repository or Environment. The `roots` axis grows the unrelated Shell catalog. The `width` axis grows the owned Submodel reference list. Each warm-up and timed request uses an independently seeded Shell. The driver checks the ordinary 204 response, removal of each Shell and thumbnail large object, and preservation of the Submodels and the peer Shell’s reference.

Use `--size 120001` for either large axis. Set `--samples` and `--concurrency` to control the number of independently seeded Shells and requests. Use `--policy claim` or `--policy conditional` and vary `--additional-rules` to compare policy costs. On the width axis, the number of stored references grows with both the requested width and the number of Shells selected for deletion.
Use `--sizes 12 --background-properties 120000` for a small target on a wide unrelated passport. Add `--plans` on a separate guarded diagnostic to check actual business rows and the authenticated SQL operations. Use `--sizes 120000 --expand-seed --timeout 240` to change 120,000 fields on the addressed passport. The fixture uses an ordinary POST to create its root and one normalized string exemplar, expands its persisted shape, and verifies all initial values through HTTP before sending the full PATCH. The timeout override marks a functional comparison. A normal POST containing the whole large passport is a separate workload.

#### Compressed DPP creation

`dpp_create.py` sends the entire JSON document to the ordinary `POST /v1/dpps`, saves the submitted bytes, verifies the 201 body and composite ETag, and independently reads every value and all three committed resource revisions. `--properties 120000` adds one sentinel, creating 120,001 string Properties in the addressed content Submodel. Each engine starts with an empty private database. The report retains the selected client deadline and a timeout lower bound if the request times out.

```bash
python3 internal/submodelrepository/enforcement_benchmark/dpp_create.py \
  --engine protected --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" \
  --output "$OUTPUT" --revision "$REVISION" --properties 120000 --scope-control
```

Add `--relationship-creator` to replace the claim-based CREATE rule with authenticated AAS and Submodel repository creator grants. This also compares the owner and independent reviewer responses and checks the three owner grants, their access revisions and both approved inheritance links. The protected `--scope-control` checks the same caller in a second scope before the authorized create. Run the same input with `--engine legacy` and the pinned binary and schema. Legacy relationship storage is shared. Use the same timeout for a latency comparison. For a separately labeled long-deadline diagnostic, set both `--timeout 900` and `--server-write-timeout 900`. The service otherwise retains its ordinary response-write deadline.

Use `--specifications 120001` to submit the ordered specification List on a metadata-only passport. The generator repeats 4,096 values. It verifies all submitted items, their persisted positions, semantic keys, and the complete reviewer and owner GETs when relationship creation is enabled. The Shell and its single metadata Submodel produce two business revisions, two owner grants and one approved inheritance link. Use `--specifications 0` for explicitly empty input.

#### Addressed Submodel paths

Run `submodel_addressed_paths.py` against each engine with the same source, binary and PostgreSQL arguments as the reference-page harness. Use `--axis roots width --size 120001` to check the unpaged and paged routes against independent large root and Property counts. Use `--axis width --only-complete --samples 5 --concurrency 1` for the whole visible response. Each case checks status, ordered paths, cursor, raw byte count and hash, then reports a separate database trace. The cache probe records resident core data and index pages when `pg_buffercache` is available. The final complete-response fixture returns 120,002 paths and reads no Property payload.

#### Submodel reference collection

Use `submodel_reference_list.py` with the same source, binary and PostgreSQL arguments as the Shell reference-list benchmark. The `roots` axis populates one typed semantic reference and a Property for every Submodel. The `width` axis gives one of four Submodels the requested number of Properties. Both axes exercise sparse and common semantic values, six matches at the end of the catalog, hidden reference families, a named policy, a readable external cursor, and a continuation. The four-root width check measures normalized reference-table visits separately from child visits. Running the same width fixture with 16 and 120,001 stored Properties verifies that the observed counts agree for each relation. The protected trace must identify the fixed database operation and shows the business relations visited for each case.

```bash
python3 internal/submodelrepository/enforcement_benchmark/submodel_reference_list.py \
  --engine protected --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" \
  --output "$OUTPUT" --size 120001 --axis roots width --samples 24 --concurrency 1 4
```

`submodel_path_list.py` measures the ordinary Environment `GET /submodels/$path` with the same arguments as the reference-page harness. Run both engines with `--axis roots width --size 120001`, then repeat with `--axis roots --size 120001 --sparse` to put the only two populated Submodels after 119,999 empty ones. Add `--populated 64` to repeat the sparse fixture with a larger occupied suffix. The ordinary profiles cover deep/core first pages, composite continuation, an independently readable external cursor, named rows, a missing anchor, and the approved hidden-Collection behavior. Each row has an expected public cursor, status, complete path array and separate diagnostic database trace. Compare hidden-Collection profiles against their approved per-engine response. All other matching cases share an expected result.

### Addressed Shell Descriptors

Run `shell_descriptor_point.py` with `--engine legacy` or `--engine protected`, the respective `--source` and `--bin-dir`, `--postgres-bin`, and a fresh `--output` directory. The default `--size 120001` compares a descriptor found among many owners with one descriptor returning that many embedded members. Both profiles call the ordinary AAS Environment point route, validate the entire body and ETag, and record a denied control. The masked-child case records nested SQL visits. The large visible unpaged response records the public fixed SQL call with outer tracing only to bound diagnostic output.

Use `shell_descriptor_asset_masks.py` with `--axis roots width --size 120001` to test the addressed Shell Descriptor READ with many descriptors and with many specific asset IDs on one descriptor. The four policy profiles hide the whole list, hide each external subject, combine those two grants, or add a third unrestricted grant. Compare the combined result to the hidden-subject response on the guarded engine and to the unrestricted response on legacy. Remaining profiles should match across engines, including the ordered serial numbers. Large visible responses collect an outer database plan to bound trace volume.

### Addressed element references

Run `top_element_reference_page.py` with `--axis roots width`, once with `--size 4` and once with `--size 120001`, on each engine. Use the same binary and PostgreSQL arguments as the addressed path benchmark and a fresh output directory for each run. The roots fixture stores one Property in each Submodel. The width fixture puts the requested number of top-level Properties in one Submodel. Each request asks for one reference.

The workload checks both returned keys, their order, the continuation, and the parent ETag. It exercises a composite cursor, a path-only cursor, a missing position, the last member and the last parent. Hiding Property values preserves their reference names. The database traces check bounded membership lookups and zero reads of element payloads on the protected reader.

### Shells created with ordered Submodel references

Run `shell_reference_create.py` against each engine with the same service, seed and input shape. The width axis varies the POST body. `many-heads` submits the selected number of references, including a reference with two keys. `many-keys` submits one reference with the selected number of keys. The roots axis varies the existing Shell catalog and submits one reference. For each 201 response the runner checks the returned representation, validator, stored key order, owner and revision. It also checks the preexisting target grants and approved inheritance links.

```sh
python3 internal/submodelrepository/enforcement_benchmark/shell_reference_create.py \
  --engine protected --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" \
  --output "$OUTPUT" --service aasrepositoryservice --shape many-heads \
  --axis width --size 100001 --samples 1 --concurrency 1 --warmups 0
```

Repeat with `--service aasenvironmentservice`, `--shape many-keys`, or `--axis roots --size 120001`. The `many` policy profile adds 1,000 rules. Use the pinned binaries, source and a fresh output directory for the legacy arm. Each observation uses a new Shell identifier. The default single observation checks correctness and elapsed time. Independent repeated rotation is required to estimate percentiles and throughput. [Paired Shell creation results](results.md#shell-creation-with-ordered-submodel-references)

### Shell-linked Submodel path listings

Exercise the ordinary signed `GET /shells/{id}/submodels/{id}/$path` with the actual AAS Repository or Environment executable. `--size` controls the Shell or physical-reference population. `--members` controls the number of addressed Collection children. A separate two-Property List checks positional masking. The Environment run also checks the direct Submodel path listing and separately authorized named and positioned child reads.

```bash
python3 internal/submodelrepository/enforcement_benchmark/shell_linked_paths.py \
  --engine protected --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" \
  --service aasenvironmentservice --axis width --mixed --size 120001 --members 3 \
  --output "$OUTPUT" --samples 1 --concurrency 1
```

Use a fresh output directory for each run. Repeat with the `aasrepositoryservice` executable and the pinned `legacy` binaries. `--axis roots --size 120001 --members 3` varies the catalog with a small output. `--axis width --size 8 --members 120001` varies the returned data independently. Each run verifies response content and captures real PostgreSQL plans; the query-shape controls distinguish the approved hidden-container result from matched-output comparisons.

### Addressed DPP element PATCH

Run `python3 dpp_element_patch.py --engine protected --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" --output "$OUTPUT" --axis width --size 120001 --inactive-rules 997 --plans` from this directory. Use `--axis roots` for the separate Shell cardinality axis. Use the same command with `--engine legacy` and omit `--plans` for the pinned binaries. The harness provisions and tears down its own PostgreSQL cluster and local token issuer, verifies persisted state and records status, ETag and separate diagnostic plans.

Add `--inherited-plan` to a protected `--plans` invocation to exercise one Shell editor inheriting UPDATE through both currently approved physical member links. The report identifies the grant, link, and business row work for that signed request.

### Addressed DPP element read plans

Run the following command separately for `roots` and `width` with the same rehearsal binaries and schema source. It creates a disposable PostgreSQL cluster, uses a reader-only scoped login for the live service, checks visible, masked, denied and cached responses, and traces one additional signed visible GET. Reports include actual stored cardinality, executed relation visits and revision checks. The command records query work without collecting release latency statistics.

```bash
python3 dpp_element_read.py --source "$SOURCE" --bin-dir "$BIN" --postgres-bin "$PG_BIN" \
  --axis roots --size 120001 --inactive-rules 998 --output "$OUT/roots"
```

### Passport deletion row counts

Run `dpp_delete.py` with `--source`, `--bin-dir`, `--postgres-bin`, `--axis roots --size 120001 --inactive-rules 998` and a new `--output` directory. Repeat in another new directory with `--axis width`. The harness seeds committed passports, verifies the read/write preconditions, traces the actual DPP writer, and checks all independently retained Property values and composite revisions after deletion. [Harness](dpp_delete.py)

## Addressed Collection and string Property writes

`named_element_write.py` benchmarks ordinary named Collection PUT and PATCH and ordinary String Property `/$value` PATCH. Use `--sizes 8 1001 120001 --axis width --width-mode addressed` to grow the target Collection or the stored branch around the Property. Use `--width-mode siblings` to grow unrelated siblings under the same Submodel, and `--axis roots` to grow unrelated Submodels. The `roots` axis keeps the addressed Collection width fixed. Select a service with `--service` and use `--linked` for a Shell-linked route. `--changed all` replaces every descendant value in a Collection. The default `--changed one` submits the same complete topology and changes one value. `--profile claim conditional masked` and `--additional-rules` vary the policy work.

Each batch verifies the complete success response, all stored Property values, physical paths and row identities, sibling positions, unrelated data and the final revision. PATCH acknowledgments are bound to their returned revisions. The greatest committed revision determines the expected final write even when a slower HTTP response arrives later. Legacy and guarded Collection PUT return no validator, so the exact receipt uses a single timed PUT client. An untimed two-client `If-Match` control verifies a successful write and a 412 against the same starting revision. `--scope-controls` adds guarded same-scope peer, foreign-scope denial and committed grant revocation checks outside timings. `--trace-db` performs a separate write after timed state verification. For a small untimed correctness pass use `--sizes 8 --verify-only`.

Run `paired.py --workload-service named-element-write` with pinned legacy and candidate binaries. Supply the workload options after `--`. Use separate rotations for Collection PUT with `--method PUT --concurrency 1`, Collection PATCH with `--method PATCH`, and the point PATCH with `--target property`. The comparison checks request, policy, fixture and response fingerprints at each size and reports latency, throughput and added latency per Property on the width axis. The control response fingerprint includes error codes, text and correlation IDs. Time measurements exclude fixture construction, exact state checks, scope probes and diagnostic writes.

The general `run.py --operation patch` workload verifies its committed state after each measured concurrency lane. Optional process observations, cold tests and SQL traces have a separate acknowledged revision window.
