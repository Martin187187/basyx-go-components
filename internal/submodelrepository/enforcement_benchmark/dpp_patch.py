################################################################################
# Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
# SPDX-License-Identifier: MIT
################################################################################

"""Measure an authenticated conditional DPP metadata PATCH and its immediately verified GET."""

import argparse
import concurrent.futures
import contextlib
import datetime
import hashlib
import json
import math
import platform
import re
import tempfile
import threading
import time
from pathlib import Path

from dpp_fixture import (
    configure_dpp_scopes,
    create_dpp_logins,
    dpp_role_environment,
    grow_dpp,
)
from dpp_search import DPP_RELATIONS
from fixture import (
    Cluster,
    available_port,
    provision,
    running_service,
    service_environment,
)
from identity import Issuer
from run import (
    archive_harness,
    collect_plans,
    costly_scans,
    extract_plans,
    file_hash,
    json_bytes,
    positive_sizes,
    request,
    write_json,
)

ROUTE = "/v1/dpps/"
WRITE_TAG = re.compile(r'^"([0-9]+-[0-9a-f]{16})"$')
READ_TAG = re.compile(r'^"([0-9]+-[0-9a-f]{16})-[0-9a-f]{16}"$')
PATCH_RELATIONS = DPP_RELATIONS | {
    "aas_payload",
    "submodel_payload",
    "resource_revision",
    "submodel_element_list",
    "asset_information_payload",
}


def patch_policy(profile):
    def rule(actor, rights):
        return {
            "ACL": {
                "ACCESS": "ALLOW",
                "RIGHTS": rights,
                "ATTRIBUTES": [{"CLAIM": "sub"}],
            },
            "OBJECTS": [{"ROUTE": ROUTE + "*"}],
            "FORMULA": {"$eq": [{"$attribute": {"CLAIM": "sub"}}, {"$strVal": actor}]},
        }

    writer = rule("editor", ["READ", "UPDATE"] if profile == "masked" else ["UPDATE"])
    if profile == "masked":
        writer["FILTER"] = {
            "FRAGMENT": "$sme.facilityId#value",
            "CONDITION": {"$boolean": False},
        }
    return {"AllAccessPermissionRules": {"rules": [writer, rule("reviewer", ["READ"])]}}


def header(worker):
    return {
        "digitalProductPassportId": f"urn:basyx:patch:{worker:04d}",
        "uniqueProductIdentifier": f"urn:basyx:product:patch:{worker:04d}",
        "granularity": "Item",
        "dppSchemaVersion": "1.0.0",
        "dppStatus": "active",
        "lastUpdate": "2025-01-02T03:04:05Z",
        "economicOperatorId": "operator-123",
        "facilityId": "initial",
    }


def seed_targets(args, cluster, axis):
    port = available_port()
    env = service_environment(cluster, axis)
    env.update(
        SERVER_PORT=str(port),
        ABAC_ENABLED="false",
        REBAC_ENABLED="false",
        RLS_PV_ENABLED="false",
        BASYX_HISTORY_MODE="off",
    )
    with running_service(
        args.bin_dir / "dppapiservice",
        args.source,
        env,
        port,
        args.output / f"seed-{axis}.log",
    ):
        for worker in range(max(args.concurrency)):
            status, _, _, _ = request(port, "", "POST", "/v1/dpps", header(worker))
            if status != 201:
                raise RuntimeError(
                    f"BENCH-DPP-PATCH-SEED ordinary passport creation returned {status}"
                )


def workers_environment(args, cluster, axis, profile, port):
    env = service_environment(cluster, axis)
    env.update(
        SERVER_PORT=str(port),
        ABAC_ENABLED="true",
        REBAC_ENABLED="false",
        BASYX_HISTORY_MODE="off",
        ABAC_MODELPATH=str(cluster.work / (profile + ".json")),
        OIDC_TRUSTLISTPATH=str(cluster.work / "trust.json"),
        ABAC_MANAGEMENT_API_ENABLED="false",
        RLS_PV_ENABLED="false",
    )
    if args.pool_limit:
        env.update(
            POSTGRES_MAXOPENCONNECTIONS=str(args.pool_limit),
            POSTGRES_MAXIDLECONNECTIONS=str(args.pool_limit),
        )
    if args.engine == "protected":
        env.update(dpp_role_environment(cluster, axis, profile))
        env.update(
            RLS_PV_DPP_WRITER_DSN=cluster.dsn(axis, "dpp_" + profile + "_writer"),
            RLS_PV_DPP_WRITER_BINDING_KEY_FILE=str(
                cluster.work / (profile + "-writer-key")
            ),
        )
    return env


def check_header(doc, worker):
    expected = header(worker)
    for key in ("lastUpdate", "facilityId"):
        expected.pop(key)
    fields = {
        key: value
        for key, value in doc.items()
        if key not in ("lastUpdate", "facilityId")
    }
    if expected != fields or not isinstance(doc.get("facilityId"), str):
        raise RuntimeError("BENCH-DPP-PATCH-HEADER wrong full committed header")
    return datetime.datetime.fromisoformat(doc["lastUpdate"])


def snapshot(port, reviewer, worker):
    path = ROUTE + header(worker)["digitalProductPassportId"]
    status, raw, _, etag = request(port, reviewer, path=path)
    if status != 200 or not READ_TAG.fullmatch(etag or ""):
        raise RuntimeError(
            f"BENCH-DPP-PATCH-PRIOR unexpected GET status/validator {status}"
        )
    return etag, check_header(json.loads(raw), worker)


def execute_pair(port, profile, tokens, worker, prior, iteration):
    path = ROUTE + header(worker)["digitalProductPassportId"]
    payload = {"facilityId": f"facility-{iteration:05d}"}
    started = time.perf_counter_ns()
    status, raw, patch_ms, tag = request(
        port, tokens[0], "PATCH", path, payload, {"If-Match": prior[0]}
    )
    if status != 200 or not WRITE_TAG.fullmatch(tag or ""):
        raise RuntimeError(
            f"BENCH-DPP-PATCH-WRITE expected 200 and composite ETag, got {status}: {raw[:280]!r}"
        )
    status, body, read_ms, etag = request(
        port, tokens[1], path=path, headers={"If-None-Match": prior[0]}
    )
    elapsed = (time.perf_counter_ns() - started) / 1e6
    match = READ_TAG.fullmatch(etag or "")
    if (
        status != 200
        or not match
        or match[1] != WRITE_TAG.fullmatch(tag)[1]
        or etag == prior[0]
    ):
        raise RuntimeError(
            f"BENCH-DPP-PATCH-GET expected a new matching composite revision, got {status}"
        )
    full = json.loads(body)
    timestamp = check_header(full, worker)
    if timestamp <= prior[1] or full["facilityId"] != payload["facilityId"]:
        raise RuntimeError("BENCH-DPP-PATCH-STATE timestamp/value did not advance")
    if profile == "masked":
        full.pop("facilityId")
    if json.loads(raw) != full:
        raise RuntimeError(
            "BENCH-DPP-PATCH-VISIBILITY PATCH and independently visible committed state disagree"
        )
    return (etag, timestamp), (elapsed, patch_ms, read_ms)


def samples_report(samples, concurrency, seconds):
    names = ("durations_ms", "patch_ms", "get_ms")
    report = {
        "concurrency": concurrency,
        "samples": len(samples),
        "total_seconds": seconds,
        "requests_per_second": len(samples) / seconds,
    }
    for index, name in enumerate(names):
        times = [s[index] for s in samples]
        ordered = sorted(times)
        report[name] = times
        prefix = "" if index == 0 else name[:-2]
        for p in (50, 95, 99):
            report[f"{prefix}p{p}_ms"] = ordered[math.ceil(p * len(ordered) / 100) - 1]
    return report


def writer_counters(cluster, axis, profile):
    if not cluster.statement_statistics:
        return None
    with cluster.connect(axis) as conn:
        advisory = conn.run(
            """SELECT coalesce(sum(s.calls) FILTER(WHERE s.toplevel),0)::bigint,
                      coalesce(sum(s.total_exec_time) FILTER(WHERE s.toplevel),0),
                      coalesce(sum(s.calls) FILTER(WHERE NOT s.toplevel),0)::bigint,
                      coalesce(sum(s.total_exec_time) FILTER(WHERE NOT s.toplevel),0)
               FROM bench_diagnostics.pg_stat_statements s
               WHERE s.dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
               AND ((s.toplevel AND s.userid=(SELECT oid FROM pg_roles WHERE rolname=:role)
                     AND starts_with(s.query,'SELECT pg_catalog.pg_advisory_lock('))
                  OR (NOT s.toplevel AND starts_with(s.query,'SELECT pg_advisory_xact_lock_shared(')))""",
            role=f"dpp_{profile}_writer",
        )[0]
        connections = conn.run(
            """SELECT coalesce(sum(s.calls),0)::bigint,coalesce(sum(s.total_exec_time),0)
                 FROM bench_diagnostics.pg_stat_statements s
                 WHERE s.dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
                   AND s.toplevel AND s.userid=(SELECT oid FROM pg_roles WHERE rolname=:role)
                   AND position('dpp_writer_safe(' IN s.query)>0""",
            role="dpp_" + profile + "_writer",
        )[0]
        return [*advisory, *connections]


def retry_report(cluster, axis, profile, before, samples):
    offset, previous = before
    current = writer_counters(cluster, axis, profile)
    with cluster.log.open("rb") as source:
        source.seek(offset)
        lines = source.read().splitlines()
    prefix = f"dpp_{profile}_writer@{axis} ".encode()
    errors = [line for line in lines if line.startswith(prefix) and b" ERROR: " in line]
    result = {
        "committed_pairs": samples,
        "serialization_aborts": sum(b"could not serialize" in line for line in errors),
    }
    if current is not None:
        result.update(
            new_checked_writer_connections=int(current[4] - previous[4]),
            connection_privilege_check_ms=float(current[5] - previous[5]),
            lock_waits_over_5ms=sum(
                line.startswith(prefix) and b"still waiting for" in line
                for line in lines
            ),
            reserved_turns=int(current[0] - previous[0]),
            reservation_statement_ms=float(current[1] - previous[1]),
            shared_turns=int(current[2] - previous[2]),
            shared_statement_ms=float(current[3] - previous[3]),
        )
    return result


def time_pairs(args, cluster, axis, ports, profile, tokens, concurrency):
    started, before = [], []

    def begin():
        before.append(
            (cluster.log.stat().st_size, writer_counters(cluster, axis, profile))
        )
        started.append(time.perf_counter())

    barrier = threading.Barrier(concurrency + 1, action=begin, timeout=60)
    warm_barrier = threading.Barrier(concurrency, timeout=60)

    def worker(index):
        port = ports[index % len(ports)]
        try:
            state = snapshot(port, tokens[1], index)
            for i in range(2):
                state, _ = execute_pair(port, profile, tokens, index, state, i)
            for i in range(args.burst_warmups):
                warm_barrier.wait()
                state, _ = execute_pair(port, profile, tokens, index, state, 80000 + i)
            barrier.wait()
            observations = []
            for i in range(index, args.samples, concurrency):
                state, duration = execute_pair(
                    port, profile, tokens, index, state, i + 2
                )
                observations.append(duration)
            return observations
        except BaseException:
            warm_barrier.abort()
            barrier.abort()
            raise

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as threads:
        jobs = [threads.submit(worker, i) for i in range(concurrency)]
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            for job in jobs:
                job.result()
            raise
        samples = [sample for job in jobs for sample in job.result()]
        seconds = time.perf_counter() - started[0]
    report = samples_report(samples, concurrency, seconds)
    report["database_contention"] = retry_report(
        cluster, axis, profile, before[0], len(samples)
    )
    return report


def denied_controls(port, tokens):
    path = ROUTE + header(0)["digitalProductPassportId"]
    state = snapshot(port, tokens[1], 0)
    for token, tag, want in [
        (tokens[1], state[0], 403),
        (tokens[0], '"0-0000000000000000"', 412),
    ]:
        status, _, _, _ = request(
            port, token, "PATCH", path, {"facilityId": "no-commit"}, {"If-Match": tag}
        )
        if status != want or snapshot(port, tokens[1], 0) != state:
            raise RuntimeError(
                f"BENCH-DPP-PATCH-DENY expected {want} with no changed revision, got {status}"
            )
    status, _, _, _ = request(
        port, tokens[1], path=path, headers={"If-None-Match": state[0]}
    )
    if status != 304:
        raise RuntimeError(
            "BENCH-DPP-PATCH-VALIDATOR unchanged committed validator must yield 304"
        )
    return [403, 412, 304]


def trace(args, cluster, axis, profile, env, port, tokens, label):
    collect_plans(cluster, axis, True, args.engine)
    try:
        with running_service(
            args.bin_dir / "dppapiservice",
            args.source,
            env,
            port,
            args.output / (label + "-trace.log"),
        ):
            state = snapshot(port, tokens[1], 0)
            execute_pair(port, profile, tokens, 0, state, 75000)
            state = snapshot(port, tokens[1], 0)
            offset = cluster.log.stat().st_size
            execute_pair(port, profile, tokens, 0, state, 75001)
            plans = extract_plans(cluster.log, offset)
    finally:
        collect_plans(cluster, axis, False, args.engine)
    scans = []
    if args.engine == "protected":
        roles = ["dpp_" + profile + "_writer", "dpp_" + profile + "_reader"]
        for role, operation in zip(roles, ["dpp_patch_facility", "dpp_by_id"]):
            if not any(
                p["Session User"] == role and operation in p["Query Text"].lower()
                for p in plans
            ):
                raise RuntimeError(
                    f"BENCH-DPP-PATCH-ROLE no {operation} plan for {role}"
                )
        scans = costly_scans(plans, PATCH_RELATIONS, roles=tuple(roles))
    return plans, scans


def measure(args, cluster, axis, size, profile, issuer, counts):
    label = f"{axis}-{size}-{profile}"
    port = available_port()
    tokens = (issuer.token("editor"), issuer.token("reviewer"))
    env = workers_environment(args, cluster, axis, profile, port)
    ports = [port] + [available_port() for _ in range(args.services - 1)]
    with contextlib.ExitStack() as processes:
        for i, endpoint in enumerate(ports):
            processes.enter_context(
                running_service(
                    args.bin_dir / "dppapiservice",
                    args.source,
                    {**env, "SERVER_PORT": str(endpoint)},
                    endpoint,
                    args.output / f"{label}-service-{i}.log",
                )
            )
        controls = denied_controls(port, tokens)
        runs = [
            time_pairs(args, cluster, axis, ports, profile, tokens, c)
            for c in args.concurrency
        ]
    plans, scans = trace(args, cluster, axis, profile, env, port, tokens, label)
    response = header(0)
    response["lastUpdate"] = "<later verified timestamp>"
    response["facilityId"] = "<exact submitted facility>"
    if profile == "masked":
        response.pop("facilityId")
    return {
        "axis": axis,
        "size": size,
        "profile": profile,
        "rules": 2,
        "operation": "dpp-facility-patch-and-get",
        "row_counts": counts,
        "request_sha256": hashlib.sha256(
            json_bytes(
                [
                    "PATCH",
                    ROUTE + "{id}",
                    {"facilityId": "facility-00000"},
                    "If-Match",
                    args.services,
                    args.retry_statistics,
                    args.burst_warmups,
                    args.pool_limit,
                ]
            )
        ).hexdigest(),
        "response_sha256": hashlib.sha256(json_bytes(response)).hexdigest(),
        "policy_sha256": file_hash(cluster.work / (profile + ".json")),
        "matched_response_fields": len(response),
        "mutated_input_fields": 1,
        "target_properties": 8,
        "denied_status": 403,
        "controls": controls,
        "runs": runs,
        "reused_connection_plans": plans,
        "unrelated_business_scans": scans,
    }


def cross_scope_condition(args, cluster, axis, issuer):
    profiles = ("visible", "masked")
    ports = {profile: available_port() for profile in profiles}
    editor, reviewer = (issuer.token(role) for role in ("editor", "reviewer"))
    path = ROUTE + header(0)["digitalProductPassportId"]
    with contextlib.ExitStack() as processes:
        for profile in profiles:
            port = ports[profile]
            env = workers_environment(args, cluster, axis, profile, port)
            processes.enter_context(
                running_service(
                    args.bin_dir / "dppapiservice",
                    args.source,
                    env,
                    port,
                    args.output / f"cross-scope-{axis}-{profile}.log",
                )
            )
        etag, _ = snapshot(ports["visible"], reviewer, 0)
        if etag != snapshot(ports["masked"], reviewer, 0)[0]:
            raise RuntimeError(
                "BENCH-DPP-PATCH-SCOPETAG different prestate for same resource"
            )
        barrier = threading.Barrier(len(profiles))

        def update(profile):
            barrier.wait(timeout=30)
            return request(
                ports[profile],
                editor,
                "PATCH",
                path,
                {"facilityId": "scope-" + profile},
                {"If-Match": etag},
            )

        with concurrent.futures.ThreadPoolExecutor(len(profiles)) as pool:
            replies = dict(zip(profiles, pool.map(update, profiles), strict=True))
        statuses = sorted(value[0] for value in replies.values())
        if statuses != [200, 412]:
            raise RuntimeError(
                f"BENCH-DPP-PATCH-SCOPECAS wrong shared-resource outcomes {statuses}"
            )
        winner = next(profile for profile, value in replies.items() if value[0] == 200)
        result = json.loads(replies[winner][1])
        for profile in profiles:
            status, state, _, new_tag = request(ports[profile], reviewer, path=path)
            full = json.loads(state)
            check_header(full, 0)
            if (
                status != 200
                or etag == new_tag
                or full["facilityId"] != "scope-" + winner
            ):
                raise RuntimeError(
                    "BENCH-DPP-PATCH-SCOPESTATE committed representation disagrees"
                )
            if winner == "masked":
                full.pop("facilityId")
            if result != full:
                raise RuntimeError(
                    "BENCH-DPP-PATCH-SCOPEMASK wrong winning writer response"
                )
    return {
        "axis": axis,
        "statuses": statuses,
        "winning_profile": winner,
        "writer_received_facility": "facilityId" in result,
        "visible_to_reviewer_in_both_scopes": True,
    }


def run_size(args, size, issuer, report):
    with (
        tempfile.TemporaryDirectory(prefix="dpp-patch-", dir="/tmp") as temp,
        Cluster(
            Path(temp), args.postgres_bin, statement_statistics=args.retry_statistics
        ).running() as cluster,
    ):
        (cluster.work / "trust.json").write_bytes(
            json_bytes([{"issuer": issuer.url, "audience": issuer.audience}])
        )
        for profile in args.profiles:
            (cluster.work / (profile + ".json")).write_bytes(
                json_bytes(patch_policy(profile))
            )
        if args.engine == "protected":
            create_dpp_logins(cluster, args.profiles, writer=True)
        report.update(cluster.environment)
        for axis in ("width", "roots"):
            provision(cluster, axis, args)
            if args.retry_statistics:
                with cluster.connect(axis) as conn:
                    conn.run("CREATE SCHEMA bench_diagnostics")
                    conn.run(
                        "CREATE EXTENSION pg_stat_statements WITH SCHEMA bench_diagnostics"
                    )
                    conn.run(
                        "REVOKE ALL ON ALL TABLES IN SCHEMA bench_diagnostics FROM PUBLIC"
                    )
                    conn.run(
                        "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bench_diagnostics FROM PUBLIC"
                    )
            counts = grow_dpp(cluster, axis, 0, size)
            seed_targets(args, cluster, axis)
            with cluster.connect(axis) as conn:
                n = max(args.concurrency)
                actual = conn.run(
                    "SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM submodel_element),(SELECT count(*) FROM property_element)"
                )[0]
                if list(actual) != [
                    counts["shells"] + n,
                    counts["elements"] + 8 * n,
                    counts["properties"] + 8 * n,
                ]:
                    raise RuntimeError(
                        "BENCH-DPP-PATCH-COUNTS unexpected actual regular target counts"
                    )
                conn.run("ANALYZE")
            counts.update(
                targets=n,
                total_shells=actual[0],
                total_elements=actual[1],
                total_properties=actual[2],
            )
            if args.engine == "protected":
                configure_dpp_scopes(cluster, axis, args, writer=True)
            for profile in args.profiles:
                case = measure(args, cluster, axis, size, profile, issuer, counts)
                report["workloads"].append(case)
                write_json(args.output / "results.json", report)
                if case["unrelated_business_scans"]:
                    raise RuntimeError(
                        f"BENCH-DPP-PATCH-SCAN unrelated data scanned on {axis}/{size}/{profile}"
                    )
            if args.engine == "protected" and set(args.profiles) == {
                "visible",
                "masked",
            }:
                control = cross_scope_condition(args, cluster, axis, issuer)
                report["cross_scope_concurrency"].append({**control, "size": size})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("bin-dir", "source", "output", "postgres-bin"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--engine", choices=("legacy", "protected"), required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--sizes", type=positive_sizes, default=[10, 120000])
    parser.add_argument("--concurrency", type=positive_sizes, default=[1, 4])
    parser.add_argument(
        "--retry-statistics",
        action="store_true",
        help="measure database lock calls separately from release timings",
    )
    parser.add_argument(
        "--burst-warmups",
        type=int,
        default=0,
        help="extra synchronized warm-up pairs per worker for separate first-use diagnostics",
    )
    parser.add_argument(
        "--pool-limit",
        type=int,
        default=0,
        help="override maximum open and idle connections per service pool for separate capacity diagnostics",
    )
    parser.add_argument("--services", type=int, default=2)
    parser.add_argument("--samples", type=int, default=24)
    parser.add_argument(
        "--profiles",
        nargs="+",
        choices=("visible", "masked"),
        default=["visible", "masked"],
    )
    args = parser.parse_args()
    if args.pool_limit < 0 or args.burst_warmups < 0:
        parser.error("pool limits and warm-up counts must be nonnegative")
    if min(args.sizes) < 6 or max(args.concurrency) > args.samples or args.services < 1:
        parser.error("fixtures require six passports and one sample per worker")
    args.output.mkdir(parents=True, exist_ok=True)
    report = {
        "complete": False,
        "engine": args.engine,
        "revision": args.revision,
        "service_processes": args.services,
        "qualification": "contention-diagnostics"
        if args.retry_statistics
        else "timed-pairs",
        "retry_statistics": args.retry_statistics,
        "kind": "conditional DPP PATCH plus independent committed GET",
        "samples": args.samples,
        "warmups": 2 + args.burst_warmups,
        "parallel_warmups": args.burst_warmups,
        "pool_limit": args.pool_limit,
        "platform": platform.platform(),
        "schema_sha256": file_hash(args.source / "database/base.sql"),
        "harness": archive_harness(args.output),
        "binaries": {
            name: file_hash(args.bin_dir / name)
            for name in ("dppapiservice", "basyxconfigurationservice")
        },
        "workloads": [],
        "cross_scope_concurrency": [],
    }
    write_json(args.output / "results.json", report)
    with Issuer().running() as issuer:
        for size in args.sizes:
            run_size(args, size, issuer, report)
    report["complete"] = True
    write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
