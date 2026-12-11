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

"""Exercise the normal DPP product-ID search on disposable PostgreSQL databases."""

import argparse
import hashlib
import json
import platform
import tempfile
from pathlib import Path
from urllib.parse import quote

import dpp_single_product as single
from dpp_fixture import (
    RELATIONSHIP_PROFILES,
    configure_dpp_scopes,
    create_dpp_logins,
    dpp_role_environment,
    grow_dpp,
    seed_dpp_grants,
)
from fixture import (
    Cluster,
    available_port,
    provision,
    running_service,
    service_environment,
)
from identity import Issuer
from run import (
    Read,
    archive_harness,
    collect_plans,
    costly_scans,
    extract_plans,
    file_hash,
    json_bytes,
    positive_sizes,
    request,
    timings,
    write_json,
)

ROUTE = "/v1/dppsByProductIds"
DPP_RELATIONS = {
    "aas",
    "asset_information",
    "aas_submodel_reference",
    "aas_submodel_reference_key",
    "aas_submodel_reference_payload",
    "submodel",
    "submodel_semantic_id_reference",
    "submodel_semantic_id_reference_key",
    "submodel_semantic_id_reference_payload",
    "submodel_element",
    "property_element",
}


def product_id(number):
    return f"urn:basyx:product:{number:08d}"


def passport_id(number):
    return f"urn:basyx:dpp:{number:08d}"


def dpp_policy(profile, point=False, extra_fields=0, passport=False):
    rule = {
        "ACL": {
            "ACCESS": "ALLOW",
            "RIGHTS": ["READ"],
            "ATTRIBUTES": [{"CLAIM": "sub"}],
        },
        "OBJECTS": [
            {
                "ROUTE": single.PASSPORT_ROUTE + "*"
                if passport
                else single.RULE_ROUTE
                if point
                else ROUTE
            }
        ],
        "FORMULA": {
            "$eq": [
                {"$attribute": {"CLAIM": "sub"}},
                {"$strVal": "overlap" if profile == "overlap" else "reader"},
            ]
        },
    }
    if profile in ("value", "element", "overlap"):
        target = "$sme.digitalProductPassportId"
        if profile in ("value", "overlap"):
            target = "$sme.economicOperatorId#value" if point else target + "#value"
        rule["FILTER"] = {
            "FRAGMENT": target,
            "CONDITION": {"$boolean": False},
        }
    if profile == "specification_mask":
        rule["FILTER"] = {
            "FRAGMENT": "$sme.contentSpecificationIds#value",
            "CONDITION": {"$boolean": False},
        }
    if point and extra_fields and profile in ("value", "overlap"):
        rule["FILTERLIST"] = [
            rule.pop("FILTER"),
            {
                "FRAGMENT": "$sme." + single.field_name(1) + "#value",
                "CONDITION": {"$boolean": False},
            },
        ]
    return {"AllAccessPermissionRules": {"rules": [rule]}}


def dpp_pages(profile):
    body = {"productIds": [product_id(n) for n in (4, 3, 2, 1, 1, 5, 6, 99999999)]}
    cursor = passport_id(2)
    if profile in ("visible", "admin"):
        first, next_page = (
            {"items": [passport_id(1), cursor], "cursor": cursor},
            {"items": [passport_id(3)]},
        )
    elif profile == "viewer":
        first = next_page = {"items": [passport_id(3)]}
    else:
        first = next_page = {"items": []}
    return [
        Read("POST", ROUTE + "?limit=2", body, first),
        Read(
            "POST", ROUTE + "?limit=2&cursor=" + quote(cursor, safe=""), body, next_page
        ),
    ]


def measure_dpp(args, cluster, axis, size, profile, issuer):
    point = args.operation != "product-search"
    passport = args.operation == "passport"
    relationships = profile in RELATIONSHIP_PROFILES | single.PARTIAL_GRANTS
    name = f"{axis}-{size}-{profile}"
    rules = cluster.work / (profile + ".json")
    port = available_port()
    env = service_environment(cluster, axis)
    env.update(
        SERVER_PORT=str(port),
        ABAC_ENABLED="true",
        ABAC_MODELPATH=str(rules),
        OIDC_TRUSTLISTPATH=str(cluster.work / "trust.json"),
        RLS_PV_ENABLED="false",
        ABAC_MANAGEMENT_API_ENABLED="false",
        BASYX_HISTORY_MODE="off",
        REBAC_ENABLED="true" if relationships else "false",
    )
    if args.engine == "protected":
        env.update(dpp_role_environment(cluster, axis, profile))
    actor = issuer.token(profile if relationships else "reader")
    if point:
        with cluster.connect(axis) as conn:
            make_pages = single.passport_reads if passport else single.product_reads
            pages = make_pages(
                profile,
                single.stored_date(conn),
                args.target_fields,
                args.specification_ids,
            )
            for page in pages:
                page.timeout_seconds = args.single_timeout_seconds
    else:
        pages = dpp_pages(profile)
    with running_service(
        args.bin_dir / "dppapiservice",
        args.source,
        env,
        port,
        args.output / (name + ".log"),
    ):
        denied = request(
            port,
            issuer.token("ungranted"),
            pages[0].method,
            pages[0].path,
            pages[0].body,
        )[0]
        if denied != 403:
            raise RuntimeError(
                f"BENCH-DPP-DENIED expected 403 for ungranted caller, got {denied}"
            )
        for page in pages:
            page.verified(port, actor)
            if passport:
                page.verify_conditional(port, actor)
        cases = []
        for label, page in zip(
            ("compressed", "full") if point else ("first", "next"), pages, strict=True
        ):
            payload = {"method": page.method, "path": page.path, "body": page.body}
            if point and args.single_timeout_seconds != 30:
                payload["client_timeout_seconds"] = args.single_timeout_seconds
            projection = {}
            if point:
                projection = {
                    "input_properties": 7 + args.target_fields + args.specification_ids,
                    **(
                        {
                            "returned_specification_ids": len(
                                page.want.get("contentSpecificationIds", [])
                            )
                        }
                        if args.specification_ids
                        else {}
                    ),
                    **(
                        {
                            "input_passport_ids": 1,
                            "passport_id_bytes": len(single.PASSPORT.encode()),
                        }
                        if passport
                        else {
                            "input_product_ids": 1,
                            "product_id_bytes": len(single.PRODUCT.encode()),
                        }
                    ),
                    "response_bytes": page.last_wire_bytes,
                    "returned_fields": len(page.want) if page.status == 200 else 0,
                }
            cases.append(
                {
                    "axis": axis,
                    "size": size,
                    "profile": profile + "-" + label,
                    "rules": 1,
                    "operation": "dpp-" + args.operation,
                    "request": payload,
                    "request_sha256": hashlib.sha256(json_bytes(payload)).hexdigest(),
                    "expected": {"field_count": projection["returned_fields"]}
                    if point
                    and max(args.target_fields, args.specification_ids) > 128
                    and page.status == 200
                    else page.want,
                    **projection,
                    **({"expected_status": page.status} if point else {}),
                    "response_sha256": hashlib.sha256(
                        json_bytes([page.status, page.want] if point else page.want)
                    ).hexdigest(),
                    "policy_sha256": file_hash(rules),
                    "denied_status": denied,
                    "runs": []
                    if args.verify_only
                    else [
                        timings(port, actor, page, c, args.samples, 2)
                        for c in args.concurrency
                    ],
                }
            )
    if args.verify_only and args.engine == "legacy":
        return cases
    collect_plans(cluster, axis, True, args.engine)
    try:
        with running_service(
            args.bin_dir / "dppapiservice",
            args.source,
            env,
            port,
            args.output / (name + "-plan.log"),
        ):
            for case, page in zip(cases, pages, strict=True):
                plans = trace_lookup(
                    cluster, port, actor, page, args.engine, profile, args.operation
                )
                case["plans"] = plans
                if args.engine == "protected":
                    if point:
                        reused = trace_lookup(
                            cluster,
                            port,
                            actor,
                            page,
                            args.engine,
                            profile,
                            args.operation,
                        )
                        case["reused_connection_plans"] = reused
                        plans = plans + reused
                    if point and args.target_fields:
                        try:
                            plans, case["target_projection_plans"] = (
                                single.projection_plans(
                                    plans,
                                    f"dpp_{profile}_reader",
                                    7 + args.target_fields,
                                    page.status == 200,
                                )
                            )
                        except RuntimeError:
                            write_json(
                                args.output / (name + "-rejected-plan.json"), plans
                            )
                            raise
                    if point and args.specification_ids:
                        try:
                            plans, case["specification_projection_plans"] = (
                                single.specification_projection_plans(
                                    plans,
                                    f"dpp_{profile}_reader",
                                    args.specification_ids,
                                    page.status == 200,
                                    profile == "specification_mask",
                                )
                            )
                        except RuntimeError:
                            write_json(
                                args.output / (name + "-rejected-plan.json"), plans
                            )
                            raise
                    case["unrelated_business_scans"] = costly_scans(
                        plans, DPP_RELATIONS, roles=(f"dpp_{profile}_reader",)
                    )
    finally:
        collect_plans(cluster, axis, False, args.engine)
    return cases


def trace_lookup(cluster, port, actor, page, engine, profile, operation):
    offset = cluster.log.stat().st_size
    page.verified(port, actor)
    plans = extract_plans(cluster.log, offset)
    verify_lookup_plan(plans, engine, profile, operation)
    return plans


def verify_lookup_plan(plans, engine, profile, operation):
    if engine == "protected":
        routines = {
            "single-product": "dpp_by_product_id",
            "product-search": "dpp_ids_by_product_ids",
            "passport": "dpp_by_id",
        }
        lookup = (
            "dpp_product_admission"
            if operation == "passport" and profile == "metadata"
            else routines[operation]
        )
        expected, role = "basyx_enforcement." + lookup + "(", f"dpp_{profile}_reader"
    else:
        expected, role = (
            ("aas" if operation == "passport" else "metadata_property"),
            "bench",
        )
    if not any(
        p["Session User"] == role
        and expected in p["Query Text"].replace('"', "").lower()
        for p in plans
    ):
        raise RuntimeError(f"BENCH-DPP-PLAN missing expected lookup by {role}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "bin-dir", "postgres-bin", "output"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument(
        "--operation",
        choices=("product-search", "single-product", "passport"),
        default="product-search",
    )
    parser.add_argument("--engine", choices=("legacy", "protected"), default="legacy")
    parser.add_argument(
        "--profiles",
        choices=(
            "visible",
            "value",
            "element",
            "viewer",
            "overlap",
            "admin",
            "shell",
            "metadata",
            "specification_mask",
        ),
        nargs="+",
        default=["visible", "value", "element"],
    )
    parser.add_argument("--sizes", type=positive_sizes, default=[10, 120000])
    parser.add_argument("--samples", type=int, default=32)
    parser.add_argument(
        "--target-fields",
        type=int,
        default=0,
        help="additional string Properties returned from the measured single-product passport",
    )
    parser.add_argument(
        "--specification-ids",
        type=int,
        default=0,
        help="ordered contentSpecificationIds inside a metadata-only target passport",
    )
    parser.add_argument(
        "--single-timeout-seconds",
        type=int,
        default=30,
        help="HTTP client deadline for a single-product response",
    )
    parser.add_argument("--concurrency", type=positive_sizes, default=[1, 8])
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="verify public responses and restricted SQL plans without collecting latency samples",
    )
    args = parser.parse_args()
    point = args.operation != "product-search"
    passport = args.operation == "passport"
    if args.single_timeout_seconds <= 0 or (
        args.single_timeout_seconds != 30 and not point
    ):
        parser.error(
            "--single-timeout-seconds requires a positive single-product deadline"
        )
    if args.specification_ids < 0 or (
        args.specification_ids and (not point or args.target_fields)
    ):
        parser.error(
            "--specification-ids requires its own nonnegative point-read cohort"
        )
    if "specification_mask" in args.profiles and not args.specification_ids:
        parser.error("specification_mask requires --specification-ids")
    if args.target_fields < 0 or (args.target_fields and not point):
        parser.error("--target-fields requires a nonnegative single-product workload")
    if not point and single.PARTIAL_GRANTS.intersection(args.profiles):
        parser.error("shell and metadata profiles apply to the single-product GET")
    if args.sizes[0] < 6 or (
        not args.verify_only and args.samples < max(args.concurrency)
    ):
        parser.error(
            "minimum size is six passports and samples must cover every concurrent client"
        )
    args.output.mkdir(parents=True, exist_ok=False)
    report = {
        "revision": args.revision,
        "engine": args.engine,
        "qualification": "responses-and-plans" if args.verify_only else "timed",
        "samples": 0 if args.verify_only else args.samples,
        "warmups": 0 if args.verify_only else 2,
        "platform": platform.platform(),
        "schema_sha256": file_hash(args.source / "database/base.sql"),
        "complete": False,
        "workloads": [],
        "harness": archive_harness(args.output),
        "binaries": {
            b: file_hash(args.bin_dir / b)
            for b in ("basyxconfigurationservice", "dppapiservice")
        },
    }
    path = args.output / "results.json"
    write_json(path, report)
    with (
        tempfile.TemporaryDirectory(prefix="dpp-bench-", dir="/tmp") as tmp,
        Issuer().running() as issuer,
        Cluster(Path(tmp), args.postgres_bin).running() as cluster,
    ):
        report.update(cluster.environment)
        (cluster.work / "trust.json").write_text(
            json.dumps([{"issuer": issuer.url, "audience": issuer.audience}])
        )
        for profile in args.profiles:
            (cluster.work / (profile + ".json")).write_bytes(
                json_bytes(dpp_policy(profile, point, args.target_fields, passport))
            )
        if args.engine == "protected":
            create_dpp_logins(cluster, args.profiles)
        for axis in ("roots", "width"):
            provision(cluster, axis, args)
            previous = 0
            for size in args.sizes:
                counts = grow_dpp(
                    cluster,
                    axis,
                    previous,
                    size,
                    point,
                    args.target_fields,
                    args.specification_ids,
                )
                if previous == 0 and args.engine == "protected":
                    configure_dpp_scopes(cluster, axis, args)
                if previous == 0:
                    seed_dpp_grants(
                        cluster, axis, args.engine, args.profiles, issuer.url, point
                    )
                    if passport:
                        with cluster.connect(axis) as conn:
                            single.prepare_passport_target(conn)
                previous = size
                for profile in args.profiles:
                    cases = measure_dpp(args, cluster, axis, size, profile, issuer)
                    report["workloads"].extend(
                        {**case, "row_counts": counts} for case in cases
                    )
                    write_json(path, report)
    report["complete"] = True
    write_json(path, report)


if __name__ == "__main__":
    main()
