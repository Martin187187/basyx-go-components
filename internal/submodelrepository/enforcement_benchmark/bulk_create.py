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

"""Compare increasing public POST bodies after small writes on the same connection pool."""

import argparse
import hashlib
import platform
import tempfile
from functools import partial
from pathlib import Path

import run
from fixture import Cluster, VALUE, grow, migrate, provision, provision_runtime
from mutation import (
    CREATOR_PROFILES,
    SubmodelCreate,
    seed_creator_group,
    select_relationship_schema,
)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--engine", choices=("normal", "protected"), required=True)
    parser.add_argument(
        "--sizes", type=run.positive_sizes, default=[1000, 10000, 100001]
    )
    parser.add_argument(
        "--shapes",
        choices=("flat", "collection"),
        nargs="+",
        default=["flat", "collection"],
    )
    parser.add_argument(
        "--policy",
        choices=("visible", "masked", "conditional", "creator", "creator-overlap"),
        default="masked",
    )
    parser.add_argument("--rules", type=int, default=1)
    parser.add_argument("--seed-properties", type=int, default=10)
    parser.add_argument("--samples", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument(
        "--at-size-warmup-batches",
        type=int,
        default=0,
        help="separately measure the first full-size batch, then warm before the steady-state sample",
    )
    parser.add_argument("--request-timeout", type=int, default=30)
    parser.set_defaults(
        controller_mode="publisher",
        control_grants="restricted",
        recording="off",
        operation="create",
        service_executable="submodelrepositoryservice",
    )
    args = parser.parse_args()
    if (
        args.concurrency < 1
        or args.samples < args.concurrency
        or args.at_size_warmup_batches < 0
        or args.rules < 1
        or args.seed_properties < 1
        or args.request_timeout < 1
        or len(args.shapes) != len(set(args.shapes))
    ):
        parser.error(
            "supply positive seed/rule/deadline values, samples covering concurrency, nonnegative warm-up batches and distinct shapes"
        )
    if args.engine == "normal":
        args.control_grants = "baseline"
    args.creator = args.policy in CREATOR_PROFILES
    return args


def verified_rows(cluster, db, operation, scoped_owner):
    owner_check = "p.policy_submodel_id=s.id" if scoped_owner else "true"
    with cluster.connect(db) as conn:
        rows = conn.run(
            f"""
            SELECT requested.suffix, count(*) FILTER (WHERE e.model_type=11), count(*) FILTER (WHERE e.model_type=10),
                count(DISTINCT e.position) FILTER (WHERE e.model_type=11),
                bool_and((CASE WHEN e.model_type=11 THEN
                    p.id IS NOT NULL AND p.value_type=24 AND {owner_check} AND
                    e.position BETWEEN 0 AND CAST(:count AS bigint)-1 AND
                    p.value_text='created-'||requested.suffix||'-'||(e.position+1)::text AND
                    e.id_short=CASE WHEN e.position=0 THEN 'Reading' ELSE 'Reading'||(e.position+1)::text END AND
                    CASE WHEN CAST(:shape AS text)='flat' THEN e.parent_sme_id IS NULL AND e.idshort_path=e.id_short
                         ELSE parent.id_short='Group' AND e.idshort_path='Group.'||e.id_short AND e.root_sme_id=parent.id END
                    ELSE e.model_type=10 AND e.position=0 AND e.id_short='Group' AND e.idshort_path='Group' AND e.parent_sme_id IS NULL AND c.id IS NOT NULL END) IS TRUE),
                min(r.revision)
            FROM unnest(CAST(:suffixes AS text[])) AS requested(suffix)
            JOIN public.submodel s ON s.submodel_identifier=CAST(:prefix AS text)||requested.suffix
            JOIN public.submodel_element e ON e.submodel_id=s.id
            LEFT JOIN public.property_element p ON p.id=e.id
            LEFT JOIN public.submodel_element parent ON parent.id=e.parent_sme_id
            LEFT JOIN public.submodel_element_collection c ON c.id=e.id
            LEFT JOIN public.resource_revision r ON r.kind='submodel' AND r.identifier=s.submodel_identifier
            WHERE s.id_short='Allowed' GROUP BY requested.suffix
            """,
            prefix=operation.prefix,
            suffixes=sorted(operation.confirmed),
            shape=operation.shape,
            count=operation.properties,
        )
    if {row[0] for row in rows} != operation.confirmed:
        raise RuntimeError("BENCH-CREATE-SCALING-IDS committed identifiers differ")
    expected = [
        operation.properties,
        int(operation.shape == "collection"),
        operation.properties,
        True,
    ]
    for suffix, *fields in rows:
        if fields[:-1] != expected or not fields[-1]:
            raise RuntimeError(
                f"BENCH-CREATE-SCALING-STATE unexpected stored rows for {suffix}: {fields!r}"
            )
        revision = fields[-1]
        digest = hashlib.sha256(("submodel:" + operation.prefix + suffix).encode())
        if operation.etags[suffix] != f'"{revision}-{digest.hexdigest()[:8]}"':
            raise RuntimeError(
                "BENCH-CREATE-SCALING-ETAG stored revision and validator differ"
            )
    return len(operation.confirmed) * operation.properties


def actor_token(args, issuer):
    return issuer.token("reader", groups=["contributors"] if args.creator else None)


def resource(args, cluster, db, issuer, label, size, shape="flat"):
    return SubmodelCreate(
        partial(run.request, timeout=args.request_timeout),
        label,
        cluster,
        db,
        size,
        shape,
        creator_issuer=issuer.url if args.creator else None,
        scoped=args.engine == "protected",
    )


def denied_controls(args, operation, port, issuer):
    unauthorized = issuer.token(
        "ungranted", groups=["independent-creators"] if args.creator else None
    )
    if operation.send(port, unauthorized)[0] != 403:
        raise RuntimeError("BENCH-CREATE-SCALING-DENY expected HTTP 403")
    if args.policy == "conditional":
        model = operation.body("field-denied")
        model["idShort"] = "Blocked"
        if (
            operation.request(
                port, actor_token(args, issuer), "POST", "/submodels", model
            )[0]
            != 403
        ):
            raise RuntimeError("BENCH-CREATE-SCALING-FORMULA expected HTTP 403")
    operation.check_denied()


def verify_ownership(cluster, db, operation):
    if not operation.creator_issuer:
        return {}
    with cluster.connect(db) as conn:
        owners = operation.verify_owners(conn)
        if operation.scoped:
            select_relationship_schema(conn, True, "independent")
            leaked = conn.run(
                """
                SELECT EXISTS(SELECT FROM public.submodel s
                    LEFT JOIN rebac_grant g ON g.object_key='submodel:'||s.auth_uuid::text
                    LEFT JOIN rebac_object_revision v ON v.object_key='submodel:'||s.auth_uuid::text
                    WHERE starts_with(s.submodel_identifier,:prefix) AND (g.object_key IS NOT NULL OR v.object_key IS NOT NULL))
            """,
                prefix=operation.prefix,
            )[0][0]
            if leaked:
                raise RuntimeError(
                    "BENCH-CREATE-SCALING-OWNERSCOPE owner or revision assigned in another scope"
                )
    return {"verified_owners_and_first_revisions": owners}


def measure_shape(args, cluster, db, issuer, rules, shape, initial, report):
    label = "scale-" + shape
    actor = actor_token(args, issuer)
    protected = args.engine == "protected"
    with run.service(args, cluster, db, issuer, rules, label, args.creator) as port:
        for properties in (2, 10):
            prewarm = resource(
                args,
                cluster,
                db,
                issuer,
                f"{label}-warm-{properties}",
                properties,
                shape,
            )
            if properties == 2:
                denied_controls(args, prewarm, port, issuer)
            prewarm.verified(port, actor)
            verified_rows(cluster, db, prewarm, protected)
            verify_ownership(cluster, db, prewarm)
        added = 12
        for size in args.sizes:
            stages = []
            if args.at_size_warmup_batches:
                stages = [
                    ("first-use", args.concurrency),
                    ("warmup", args.concurrency * args.at_size_warmup_batches),
                ]
            stages.append(("warm" if stages else "", args.samples))
            observations = []
            for phase, samples in stages:
                name = f"{label}-{size}" + (f"-{phase}" if phase else "")
                operation = resource(args, cluster, db, issuer, name, size, shape)
                result = time_stage(args, operation, port, actor, samples, report)
                observations.append((phase, operation, result))
            for phase, operation, result in observations:
                case = create_observation(
                    args, cluster, db, rules, initial, added, phase, operation, result
                )
                added += case["row_counts"]["verified_new_properties"]
                category = "at_size_warmups" if phase == "warmup" else "workloads"
                report.setdefault(category, []).append(case)
            run.write_json(args.output / "results.json", report)
            print(shape, size, f"p50 {result['p50_ms']:.2f} ms", flush=True)


def time_stage(args, operation, port, actor, samples, report):
    try:
        return run.timings(port, actor, operation, args.concurrency, samples, 0)
    except TimeoutError:
        report["failure"] = {
            "reason": "request timeout",
            "axis": operation.shape,
            "size": operation.properties,
            "acknowledged": len(operation.confirmed),
        }
        run.write_json(args.output / "results.json", report)
        raise


def create_observation(
    args, cluster, db, rules, initial, added, phase, operation, result
):
    verified = verified_rows(cluster, db, operation, args.engine == "protected")
    if len(operation.confirmed) != result["samples"]:
        raise RuntimeError("BENCH-CREATE-SCALING-COUNT accepted request count changed")
    return {
        "axis": operation.shape,
        "size": operation.properties,
        "profile": args.policy + ("-" + phase if phase else ""),
        "rules": args.rules,
        "operation": "create",
        "policy_sha256": hashlib.sha256(run.json_bytes(rules)).hexdigest(),
        "request_sha256": hashlib.sha256(
            run.json_bytes([operation.body("1"), args.request_timeout])
        ).hexdigest(),
        "response_sha256": hashlib.sha256(
            run.json_bytes([operation.body("1"), operation.want])
        ).hexdigest(),
        "row_counts": {
            "initial": initial,
            "previously_submitted_properties": added,
            "verified_new_properties": verified,
            **verify_ownership(cluster, db, operation),
        },
        "denied_status": 403,
        "runs": [result],
    }


def verify_writer(args, cluster, db, issuer, rules):
    label = "verify-fixed-writer"
    operation = resource(args, cluster, db, issuer, label, 2)
    run.collect_plans(cluster, db, True, "protected")
    try:
        with run.service(args, cluster, db, issuer, rules, label, args.creator) as port:
            offset = cluster.log.stat().st_size
            operation.verified(port, actor_token(args, issuer))
            plans = run.extract_plans(cluster.log, offset, compact_constraints=True)
        run.verify_protected_operation(plans, "create", "off")
        verified_rows(cluster, db, operation, True)
        verify_ownership(cluster, db, operation)
        return plans
    finally:
        run.collect_plans(cluster, db, False, "protected")


def main():
    args = arguments()
    args.output.mkdir(parents=True, exist_ok=False)
    report = {
        "revision": args.revision,
        "engine": args.engine,
        "complete": False,
        "workloads": [],
        "warmups": 2,
        "first_post_property_counts": [2, 10],
        "at_size_warmup_batches": args.at_size_warmup_batches,
        "concurrency": args.concurrency,
        "seed_properties": args.seed_properties,
        "request_timeout_seconds": args.request_timeout,
        "samples": args.samples,
        "recording": args.recording,
        "control_grants": args.control_grants
        if args.engine == "protected"
        else "baseline",
        "controller_mode": args.controller_mode
        if args.engine == "protected"
        else "baseline",
        "schema_sha256": run.file_hash(args.source / "database/base.sql"),
        "platform": platform.platform(),
        "harness": run.archive_harness(args.output),
        "binaries": {
            binary: run.file_hash(args.bin_dir / binary)
            for binary in ("basyxconfigurationservice", args.service_executable)
        },
    }
    rules = run.policy(args.policy, args.rules, "create", "", run.PATH, "")
    with (
        tempfile.TemporaryDirectory(prefix="basyx-bulk-create-") as tmp,
        run.Issuer().running() as issuer,
    ):
        cluster = Cluster(Path(tmp), args.postgres_bin)
        with cluster.running():
            protected = args.engine == "protected"
            if protected:
                provision_runtime(cluster, True, True, False, args.creator, False)
                if args.creator:
                    with cluster.connect("postgres") as owner:
                        cluster.create_login(owner, "sm_create_peer")
            report.update(cluster.environment)
            for shape in args.shapes:
                db = "width" if shape == "flat" else "roots"
                provision(cluster, db, args)
                size, properties_per_root = (
                    (args.seed_properties, 1)
                    if db == "width"
                    else (1, args.seed_properties)
                )
                initial = grow(cluster, db, 0, size, VALUE, properties_per_root, 0, 0)
                if protected:
                    report.setdefault("migrations", {})[shape] = migrate(
                        cluster,
                        db,
                        args,
                        issuer.url,
                        additional_scopes=[
                            {"name": "independent", "logins": ["sm_create_peer"]}
                        ]
                        if args.creator
                        else (),
                    )
                if args.creator:
                    seed_creator_group(cluster, db, issuer.url, protected)
                    if protected:
                        seed_creator_group(
                            cluster,
                            db,
                            issuer.url,
                            True,
                            "independent-creators",
                            "independent",
                        )
                measure_shape(args, cluster, db, issuer, rules, shape, initial, report)
            if protected:
                report["fixed_writer_plans"] = verify_writer(
                    args, cluster, db, issuer, rules
                )
    report["complete"] = True
    run.write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
