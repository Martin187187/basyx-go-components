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

"""Measure dated snapshot and diff reads after equivalent real DPP writes."""

import json
import tempfile
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import partial
from hashlib import file_digest, sha256
from http.client import HTTPConnection
from math import ceil
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from types import SimpleNamespace
from urllib.parse import quote, urlencode

from dpp_compound_patch import SECTION, document
from dpp_fixture import configure_dpp_scopes, create_dpp_logins, dpp_role_environment
from fixture import (
    Cluster,
    available_port,
    provision,
    running_service,
    service_environment,
)
from identity import Issuer
from shell_benchmark import read_rule

PASSPORT = "urn:basyx:history:controlled-passport"
LIVE = "/v1/dpps/" + PASSPORT
DATED = "/v1/dppsByIdAndDate/"
HISTORY = {
    "BASYX_HISTORY_MODE": "audit",
    "BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL": "10",
    "BASYX_HISTORY_RETENTION_DAYS": "0",
    "BASYX_HISTORY_IMMUTABILITY": "none",
    "BASYX_HISTORY_EVIDENCE_ENABLED": "false",
    "BASYX_HISTORY_EVIDENCE_PROVIDER": "none",
    "BASYX_HISTORY_INTEGRITY_ANCHOR_PROVIDER": "none",
}


def authorized_policy(issuer, directory, decoys, profile):
    trust = directory / "trust.json"
    trust.write_text(json.dumps([{"issuer": issuer.url, "audience": issuer.audience}]))
    path = directory / "dpp-history-rules.json"
    actors = ["reviewer"] + [f"historical-decoy-{index}" for index in range(decoys)]
    rules = [read_rule(actor, DATED + "*") for actor in actors]
    if profile == "overlap":
        restricted = read_rule("reviewer", DATED + "*")
        restricted["FILTER"] = {
            "FRAGMENT": "$sme.lastUpdate#value",
            "CONDITION": {"$boolean": False},
        }
        rules.append(restricted)
    path.write_text(json.dumps({"AllAccessPermissionRules": {"rules": rules}}))
    return {
        "ABAC_ENABLED": "true",
        "REBAC_ENABLED": "false",
        "OIDC_TRUSTLISTPATH": str(trust),
        "ABAC_MODELPATH": str(path),
        "ABAC_MANAGEMENT_API_ENABLED": "false",
    }


def history_checkpoint(cluster):
    with cluster.connect("roots") as conn:
        versions = conn.run(
            """SELECT valid_from::text,payload_type FROM public.aas_history
                 WHERE identifier=:passport
               UNION ALL SELECT valid_from::text,payload_type
                 FROM public.submodel_history WHERE starts_with(identifier,:prefix)""",
            passport=PASSPORT,
            prefix=PASSPORT + "/submodels/",
        )
    instant = max(datetime.fromisoformat(row[0]) for row in versions)
    return instant.astimezone(timezone.utc), any(row[1] == "diff" for row in versions)


def canonical_history(value):
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    for symbol in ("<", ">", "&", "\u2028", "\u2029"):
        encoded = encoded.replace(symbol, f"\\u{ord(symbol):04x}")
    return encoded


def append_content_version(conn, member, at, document, operations, previous_hash):
    content = canonical_history(document)
    patch = None if operations is None else canonical_history(operations)
    payload_type = "snapshot" if patch is None else "diff"
    content_hash = sha256(content.encode()).hexdigest()
    payload_hash = content_hash if patch is None else sha256(patch.encode()).hexdigest()
    metadata = dict(
        hashContract="basyx-history-row-v2",
        entityType="submodel_history",
        identifier=member,
        changeType="UPDATE",
        timestamp=at.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        deleted=False,
        payloadType=payload_type,
        contentHash=content_hash,
        payloadHash=payload_hash,
        previousHash=previous_hash,
        requestId="",
        correlationId="",
        actorSubject="",
        actorIssuer="",
        clientId="",
        endpoint="",
        httpMethod="",
        authorizationResult="",
        policyId="",
        matchedRuleId="",
        sourceIp="",
        userAgent="",
        operation="",
    )
    metadata["timestamp"] = metadata["timestamp"][:-1].rstrip("0").rstrip(".") + "Z"
    row_hash = sha256(canonical_history(metadata).encode()).hexdigest()
    conn.run(
        """UPDATE public.submodel_history SET valid_to=CAST(:at AS timestamptz)
           WHERE identifier=:member AND valid_to IS NULL""",
        member=member,
        at=at.isoformat(),
    )
    conn.run(
        """WITH version AS (
             INSERT INTO public.submodel_history(identifier,change_type,valid_from,
               operation_time,payload_type,previous_hash,content_hash,payload_hash,row_hash)
             VALUES (:member,'UPDATE',CAST(:at AS timestamptz),CAST(:at AS timestamptz),
               :kind,:previous,:content_hash,:payload_hash,:row_hash)
             RETURNING history_id
           ) INSERT INTO public.submodel_history_payload(history_id,snapshot,diff)
             SELECT history_id,CAST(:snapshot AS jsonb),CAST(:diff AS jsonb)
             FROM version""",
        member=member,
        at=at.isoformat(),
        kind=payload_type,
        previous=previous_hash,
        content_hash=content_hash,
        payload_hash=payload_hash,
        row_hash=row_hash,
        snapshot=content if patch is None else None,
        diff=patch,
    )
    return row_hash


def seed_wide_history(cluster, args, first_date):
    created = first_date + timedelta(microseconds=1)
    updated = created + timedelta(microseconds=1)
    with cluster.connect("roots") as conn:
        rows = conn.run(
            """SELECT h.identifier,h.row_hash,p.snapshot::text
               FROM public.submodel_history h
               JOIN public.submodel_history_payload p USING(history_id)
               WHERE starts_with(h.identifier,:prefix)
                 AND h.identifier<>:metadata AND p.snapshot IS NOT NULL""",
            prefix=PASSPORT + "/submodels/",
            metadata=PASSPORT + "/submodels/DppMetadata",
        )
        if len(rows) != 1:
            raise RuntimeError(
                "BENCH-DPP-HISTORY-FIXTURE expected one content checkpoint"
            )
        member, previous, encoded = rows[0]
        snapshot = json.loads(encoded)
        originals = {item["idShort"]: item for item in snapshot["submodelElements"]}
        template = originals["P000000"]
        elements = [
            dict(template, idShort=f"P{index:06d}", value=f"initial-{index:06d}")
            for index in range(args.size)
        ]
        if args.shape == "collection":
            tree = {
                "idShort": "StoredTree",
                "modelType": "SubmodelElementCollection",
                "value": elements,
            }
            snapshot["submodelElements"] = [tree, originals["Retained"]]
        else:
            snapshot["submodelElements"] = elements + [originals["Retained"]]
        previous = append_content_version(
            conn, member, created, snapshot, None, previous
        )
        delta = []
        for index in range(args.edits):
            value = f"changed-{index}"
            elements[index]["value"] = value
            delta.append(
                {
                    "op": "replace",
                    "path": (
                        f"/submodelElements/0/value/{index}/value"
                        if args.shape == "collection"
                        else f"/submodelElements/{index}/value"
                    ),
                    "value": value,
                }
            )
        append_content_version(conn, member, updated, snapshot, delta, previous)
    return created, updated


def dated_path(instant, representation):
    query = urlencode({"date": instant.isoformat(), "representation": representation})
    return DATED + quote(PASSPORT, safe=":") + "?" + query


def request(port, method, path, token="", value=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=180)
    headers = {"Authorization": "Bearer " + token} if token else {}
    payload = json.dumps(value).encode() if value is not None else None
    if payload is not None:
        headers["Content-Type"] = "application/json"
    started = perf_counter_ns()
    try:
        connection.request(method, path, body=payload, headers=headers)
        reply = connection.getresponse()
        data = reply.read()
        elapsed_ms = (perf_counter_ns() - started) / 1e6
        return dict(
            status=reply.status,
            etag=reply.getheader("ETag"),
            bytes=len(data),
            sha256=sha256(data).hexdigest(),
            ms=elapsed_ms,
            error=data[:400].decode(errors="replace") if reply.status >= 400 else None,
        )
    finally:
        connection.close()


def summarize(arms):
    summary = {}
    for pair, legacy in arms["legacy"].items():
        guarded = arms["guarded"][pair]
        samples = legacy["samples"] + guarded["samples"]
        if any(
            sample["status"] != 200 or sample["etag"] is not None for sample in samples
        ):
            raise RuntimeError(f"BENCH-DPP-HISTORY-HTTP unexpected response for {pair}")
        if len({sample["sha256"] for sample in samples}) != 1:
            raise RuntimeError(f"BENCH-DPP-HISTORY-BODY payload mismatch for {pair}")
        summary[pair] = dict(
            bytes=samples[0]["bytes"],
            samples=len(legacy["samples"]),
            expected_sha256=samples[0]["sha256"],
            legacy=latency_and_throughput(legacy),
            guarded=latency_and_throughput(guarded),
        )
    return summary


def assert_versions_differ(summary, representations):
    for representation in representations:
        original = summary["snapshot-" + representation]
        changed = summary["delta-" + representation]
        if original["expected_sha256"] == changed["expected_sha256"]:
            raise RuntimeError(
                f"BENCH-DPP-HISTORY-VERSION unchanged {representation} body"
            )


def binary_digests(directory):
    executables = {}
    for name in ("basyxconfigurationservice", "dppapiservice"):
        with (directory / name).open("rb") as binary:
            executables[name] = file_digest(binary, "sha256").hexdigest()
    return executables


def latency_and_throughput(result):
    latency = sorted(sample["ms"] for sample in result["samples"])
    count = len(latency)
    stats = dict(p50_ms=median(latency), requests_per_second=count / result["seconds"])
    if count >= 20:
        stats["p95_ms"] = latency[ceil(0.95 * count) - 1]
    if count >= 100:
        stats["p99_ms"] = latency[ceil(0.99 * count) - 1]
    return stats


def measure_versions(port, cases, token, args, arms, engine, block):
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        for label, path in cases.items():
            get = partial(request, port, "GET", path, token=token)
            warm = get()
            if warm["status"] != 200:
                raise RuntimeError(f"BENCH-DPP-HISTORY-WARMUP {engine} {label}: {warm}")
            if args.parallel_warmups:
                warmups = [
                    pool.submit(get)
                    for _ in range(args.parallel_warmups * args.concurrency)
                ]
                if any(warm.result()["status"] != 200 for warm in warmups):
                    raise RuntimeError(
                        f"BENCH-DPP-HISTORY-PARALLEL-WARMUP {engine} {label}"
                    )
            started = perf_counter_ns()
            futures = [pool.submit(get) for _ in range(args.runs)]
            samples = [future.result() for future in futures]
            elapsed = (perf_counter_ns() - started) / 1e9
            result = arms[engine].setdefault(
                label, {"samples": [], "seconds": 0.0, "blocks": []}
            )
            result["samples"].extend(samples)
            result["seconds"] += elapsed
            result["blocks"].append(
                {"block": block, "samples": len(samples), "seconds": elapsed}
            )
            (args.output / "arms.json").write_text(json.dumps(arms, indent=2) + "\n")


def add_background_history(cluster, count):
    if count == 0:
        return
    with cluster.connect("roots") as conn:
        for kind, model in (
            ("aas", "AssetAdministrationShell"),
            ("submodel", "Submodel"),
        ):
            history = kind + "_history"
            conn.run(
                f"""WITH documents AS MATERIALIZED (
              SELECT identifier,
                 jsonb_build_object('id',identifier,'modelType',CAST(:model AS text))
                   AS document,
                 '{{"id":'||to_json(identifier)::text||',"modelType":'||
                   to_json(CAST(:model AS text))::text||'}}' AS canonical
              FROM (SELECT 'urn:other-history:'||CAST(:family AS text)||':'||key
                      AS identifier
                    FROM generate_series(1,CAST(:amount AS integer)) key) keys
            ), written AS (
              INSERT INTO public.{history}(identifier,change_type,valid_from,
                operation_time,content_hash,payload_hash,row_hash)
                SELECT identifier,'CREATE','2025-01-01T00:00:00Z',
                  '2025-01-01T00:00:00Z',hash,hash,''
                FROM (SELECT *,encode(sha256(convert_to(canonical,'UTF8')),'hex')
                      AS hash FROM documents) initial
              RETURNING history_id,identifier
            ) INSERT INTO public.{history}_payload(history_id,snapshot)
               SELECT written.history_id,documents.document
                 FROM written JOIN documents USING(identifier)""",
                model=model,
                family=kind,
                amount=count,
            )
            conn.run(f"ANALYZE public.{history}")
            conn.run(f"ANALYZE public.{history}_payload")
            check = conn.run(
                f"SELECT count(*) FROM public.{history} "
                "WHERE starts_with(identifier,'urn:other-history:')"
            )
            if check != [[count]]:
                raise RuntimeError(
                    f"BENCH-DPP-HISTORY-COUNT invalid {kind} history count"
                )


def prepare_candidate(cluster, args, base_policy):
    with cluster.connect("postgres") as conn:
        conn.run("CREATE DATABASE width TEMPLATE roots")
    profile = "history"
    pinned = cluster.work / (profile + ".json")
    pinned.write_bytes(base_policy.read_bytes())
    create_dpp_logins(cluster, [profile])
    configure_dpp_scopes(
        cluster,
        "width",
        SimpleNamespace(
            profiles=[profile],
            source=args.source,
            bin_dir=args.bin_dir,
            output=args.output,
        ),
    )
    return (
        service_environment(cluster, "width")
        | dpp_role_environment(cluster, "width", profile)
        | {"ABAC_MODELPATH": str(pinned)}
    )


def compare_read_processes(args, cluster, policy_env, cases, token):
    legacy = service_environment(cluster, "roots") | {"RLS_PV_ENABLED": "false"}
    guarded = prepare_candidate(cluster, args, Path(policy_env["ABAC_MODELPATH"]))
    processes = {
        "legacy": (args.legacy_bin / "dppapiservice", args.legacy_source, legacy),
        "guarded": (args.bin_dir / "dppapiservice", args.source, guarded),
    }
    arms = {"legacy": {}, "guarded": {}}
    for block in range(args.blocks):
        order = ("legacy", "guarded") if block % 2 == 0 else ("guarded", "legacy")
        for engine in order:
            port = available_port()
            executable, source, extras = processes[engine]
            env = (
                policy_env
                | extras
                | {
                    "SERVER_PORT": str(port),
                    "BASYX_HISTORY_MODE": "off",
                }
            )
            with running_service(
                executable, source, env, port, args.output / f"{block}-{engine}.log"
            ):
                measure_versions(port, cases, token, args, arms, engine, block)
    return arms


def main(args):
    args.output.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix="dpp-history-scale-") as name,
        Issuer().running() as issuer,
        Cluster(Path(name), args.postgres_bin).running() as cluster,
    ):
        legacy = SimpleNamespace(
            source=args.legacy_source, bin_dir=args.legacy_bin, output=args.output
        )
        provision(cluster, "roots", legacy)
        add_background_history(cluster, args.background_history)
        port = available_port()
        base = service_environment(cluster, "roots") | {
            "SERVER_PORT": str(port),
            "REBAC_ENABLED": "false",
        }
        old_bin = args.legacy_bin / "dppapiservice"
        with running_service(
            old_bin,
            args.legacy_source,
            base | HISTORY | {"ABAC_ENABLED": "false"},
            port,
            args.output / "seed.log",
        ):
            initial, _ = document(args.size if args.seed == "ordinary" else 4, SECTION)
            initial["digitalProductPassportId"] = PASSPORT
            create = request(port, "POST", "/v1/dpps", value=initial)
            if create["status"] != 201:
                raise RuntimeError(f"BENCH-DPP-HISTORY-CREATE {create}")
            created, _ = history_checkpoint(cluster)
            if args.seed == "ordinary":
                patch = {
                    SECTION: {
                        f"P{index:06d}": f"changed-{index}"
                        for index in range(args.edits)
                    }
                }
                update = request(port, "PATCH", LIVE, value=patch)
                if update["status"] != 200:
                    raise RuntimeError(f"BENCH-DPP-HISTORY-UPDATE {update}")
                updated, has_diff = history_checkpoint(cluster)
                write_update_ms = update["ms"]
        if args.seed == "history":
            created, updated = seed_wide_history(cluster, args, created)
            has_diff, write_update_ms = True, None
        if not has_diff or not created < updated:
            raise RuntimeError(
                "BENCH-DPP-HISTORY-FIXTURE the ordinary update did not store a delta"
            )
        policy_env = authorized_policy(issuer, cluster.work, args.decoys, args.policy)
        cases = {
            f"{name}-{rep}": dated_path(at, rep)
            for name, at in [("snapshot", created), ("delta", updated)]
            for rep in args.representations
        }
        arms = compare_read_processes(
            args, cluster, policy_env, cases, issuer.token("reviewer")
        )
        summary = summarize(arms)
        assert_versions_differ(summary, args.representations)
        report = dict(
            properties=args.size + 1,
            edits=args.edits,
            decoy_rules=args.decoys,
            policy=args.policy,
            seed=args.seed,
            shape=args.shape,
            parallel_warmup_batches=args.parallel_warmups,
            concurrency=args.concurrency,
            blocks=args.blocks,
            background_histories_per_kind=args.background_history,
            write_create_ms=create["ms"],
            write_update_ms=write_update_ms,
            legacy_binaries=binary_digests(args.legacy_bin),
            guarded_binaries=binary_digests(args.bin_dir),
            created=created.isoformat(),
            updated=updated.isoformat(),
            summary=summary,
        )
        (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    for item in (
        "source",
        "bin-dir",
        "postgres-bin",
        "output",
        "legacy-source",
        "legacy-bin",
    ):
        parser.add_argument("--" + item, type=Path, required=True)
    parser.add_argument("--size", type=int, required=True)
    parser.add_argument("--edits", type=int, default=1)
    parser.add_argument("--background-history", type=int, default=0)
    parser.add_argument("--decoys", type=int, default=0)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--seed", choices=("ordinary", "history"), default="ordinary")
    parser.add_argument("--shape", choices=("flat", "collection"), default="flat")
    parser.add_argument("--blocks", type=int, default=1)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--parallel-warmups", type=int, default=0)
    parser.add_argument(
        "--policy", choices=("unrestricted", "overlap"), default="unrestricted"
    )
    parser.add_argument(
        "--representations",
        nargs="+",
        choices=("compressed", "full"),
        default=("compressed", "full"),
    )
    args = parser.parse_args()
    if not 0 < args.edits <= args.size or not 1 <= args.concurrency <= args.runs:
        parser.error("require 0 < edits <= size and 1 <= concurrency <= runs")
    if args.shape != "flat" and args.seed != "history":
        parser.error("collection workload requires an archived synthetic fixture")
    if args.parallel_warmups < 0:
        parser.error("parallel warm-up batches must be nonnegative")
    if args.blocks < 1:
        parser.error("require at least one comparison block")
    if min(args.background_history, args.decoys) < 0:
        parser.error("background history and decoy rule counts must be nonnegative")
    main(args)
