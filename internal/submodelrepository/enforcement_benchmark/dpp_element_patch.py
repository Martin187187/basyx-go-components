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


"""Compare the ordinary compressed DPP element PATCH at matching width and root counts."""

import argparse
import json
import tempfile
from pathlib import Path
from urllib.parse import quote

from dpp_compound_patch import SECTION, document, expand_existing_content
from dpp_fixture import add_passports, configure_dpp_scopes, create_dpp_logins
from dpp_patch import PATCH_RELATIONS, WRITE_TAG, workers_environment
from fixture import Cluster, available_port, provision, running_service, service_environment
from identity import Issuer, b64
from run import collect_plans, costly_scans, extract_plans, file_hash, json_bytes, request, write_json
from shell_benchmark import read_rule


def policy(inactive_rules):
    rules = []
    for name in ["editor", "masked", "denied", *(f"inactive-{i}" for i in range(inactive_rules))]:
        rule = read_rule(name, "/v1/dpps/*")
        rule["ACL"]["RIGHTS"] = ["READ" if name == "denied" else "UPDATE"]
        if name == "masked":
            rule["FILTER"] = {"FRAGMENT": "$sme.P000000#value", "CONDITION": {"$boolean": False}}
        rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


def seed(args, cluster):
    provision(cluster, "roots", args)
    port = available_port()
    env = service_environment(cluster, "roots") | {
        "SERVER_PORT": str(port), "ABAC_ENABLED": "false", "REBAC_ENABLED": "false",
        "RLS_PV_ENABLED": "false", "BASYX_HISTORY_MODE": "off",
    }
    doc, _ = document(1, SECTION)
    identifier = doc["digitalProductPassportId"]
    with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "seed.log"):
        status, body, _, _ = request(port, "", "POST", "/v1/dpps", doc)
        if status != 201:
            raise RuntimeError(f"BENCH-ELEMENT-SEED {status} {body[:250]!r}")
    if args.axis == "width" and args.size > 1:
        expand_existing_content(cluster, "roots", identifier, args.size)
    with cluster.connect("roots") as conn:
        if args.axis == "roots":
            conn.run("SET enable_seqscan=off")
            for first in range(1, args.size, 5000):
                add_passports(conn, first, min(first + 4999, args.size - 1), ("", ""))
        conn.run("ANALYZE")
        counts = conn.run("""SELECT (SELECT count(*) FROM aas),
            (SELECT count(*) FROM submodel_element e JOIN submodel s ON s.id=e.submodel_id
             WHERE starts_with(s.submodel_identifier,:base) AND s.id_short<>'DppMetadata')""",
            base=identifier + "/submodels/")[0]
    expected = [1, args.size + 1] if args.axis == "width" else [args.size, 2]
    if list(counts) != expected:
        raise RuntimeError(f"BENCH-ELEMENT-SIZE {counts!r} != {expected!r}")
    return identifier, counts


def state(cluster, identifier):
    with cluster.connect("roots") as conn:
        db_state = conn.run("""SELECT count(*),max(p.value_text) FILTER (WHERE e.id_short='P000000'),
            count(*) FILTER(WHERE e.id_short='Retained' AND p.value_text='unchanged' OR
                e.id_short ~ '^P[0-9]{6}$' AND e.id_short<>'P000000' AND p.value_text='initial-'||substring(e.id_short FROM 2)),
            max(h.administrative_information_payload::text)
            FROM submodel s JOIN submodel_element e ON e.submodel_id=s.id JOIN property_element p ON p.id=e.id
            JOIN submodel_payload h ON h.submodel_id=s.id WHERE starts_with(s.submodel_identifier,:base)
            AND s.id_short<>'DppMetadata'""",base=identifier+"/submodels/")[0]
        revisions = conn.run("""SELECT kind,identifier,revision FROM resource_revision
            WHERE identifier=:id OR starts_with(identifier,:base) ORDER BY kind,identifier""",
            id=identifier,base=identifier+"/submodels/")
    if [row[0] for row in revisions] != ["aas", "submodel", "submodel"]:
        raise RuntimeError(f"BENCH-ELEMENT-REVISIONS expected Shell and both Submodel revisions: {revisions!r}")
    return list(db_state), [row[-1] for row in revisions]


def probe(args, port, path, token, value, condition="*"):
    return request(port, token, "PATCH", path, value, {"If-Match": condition}, timeout=args.timeout)


def check_write(args, port, path, token, value, masked):
    status, body, elapsed, tag = probe(args, port, path, token, value)
    expected = b"" if masked else json_bytes(value) + b"\n"
    if status != 200 or body != expected or not WRITE_TAG.fullmatch(tag or ""):
        raise RuntimeError(f"BENCH-ELEMENT-WRITE {status} {body[:250]!r} {tag!r}")
    return {"status": status, "body": body.decode(), "bytes": len(body), "etag": tag, "elapsed_ms": elapsed}


def check_cases(args, cluster, issuer, identifier, port, path):
    before, initial_revisions = state(cluster, identifier)
    controls = []
    if before[2] != before[0] - 1 or before[1] != "initial-000000":
        raise RuntimeError(f"BENCH-ELEMENT-BEFORE {before}")
    for actor, condition, expected, code in [
        ("denied", "*", 403, "Middleware-403-Rules-Forbidden-Denied"),
        ("editor", '"expired"', 412, "COMMON-412-Conditional-PreconditionFailed-Precondition"),
    ]:
        status, body, _, tag = probe(args, port, path, issuer.token(actor), "must-stay-unchanged", condition)
        messages = json.loads(body)["messages"]
        if status != expected or tag is not None or [message["correlationId"] for message in messages] != [code]:
            raise RuntimeError(f"BENCH-ELEMENT-CONTROL {actor} {status} {body[:250]!r} {tag!r}")
        if state(cluster, identifier) != (before, initial_revisions):
            raise RuntimeError(f"BENCH-ELEMENT-DENIED {actor} {status}")
        controls.append({"actor": actor, "status": status, "error_code": code, "etag": tag})
    samples = []
    for actor in ("editor", "masked"):
        samples.append(check_write(args, port, path, issuer.token(actor), "written-" + actor, actor == "masked"))
    after, revisions = state(cluster, identifier)
    members_advanced = all(
        revision > previous
        for revision, previous in zip(revisions[1:], initial_revisions[1:], strict=True)
    )
    expected_state = [before[0], "written-masked", before[2], before[3]]
    if after != expected_state or revisions[0] != initial_revisions[0] or not members_advanced:
        raise RuntimeError(f"BENCH-ELEMENT-AFTER {after!r} {revisions!r}")
    return {
        "controls": controls,
        "writes": samples,
        "untouched_siblings": after[2],
        "member_revisions": revisions,
    }


def seed_inherited_editor(cluster, issuer, identifier):
    actor = "inherited-editor"
    key = "user:" + b64(issuer.url.encode()) + "." + b64(actor.encode())
    with cluster.connect("roots") as conn:
        conn.run("""SELECT set_config('search_path',quote_ident(schema_name)||',pg_catalog',false)
            FROM basyx_enforcement.relationship_scope WHERE scope_name='dpp_visible'""")
        grants = conn.run("""INSERT INTO rebac_grant(object_key,object_type,object_uuid,relation,
            subject_type,subject_key,subject_issuer,subject_name,created_by)
            SELECT 'aas:'||auth_uuid::text,'aas',auth_uuid,'editor','user',:key,:issuer,:actor,'benchmark'
            FROM public.aas WHERE aas_id=:id RETURNING object_uuid::text""", key=key, issuer=issuer.url, actor=actor, id=identifier)
        links = conn.run("""INSERT INTO rebac_submodel_link(aas_uuid,submodel_uuid,approved_by)
            SELECT a.auth_uuid,s.auth_uuid,:key FROM public.aas a
            JOIN public.aas_submodel_reference r ON r.aas_id=a.id
            JOIN public.aas_submodel_reference_key k ON k.reference_id=r.id AND k.position=0
            JOIN public.submodel s ON s.submodel_identifier=k.value
            WHERE a.aas_id=:id RETURNING submodel_uuid::text""", key=key, id=identifier)
    if len(grants) != 1 or len(links) != 2:
        raise RuntimeError(f"BENCH-ELEMENT-INHERITED expected one Shell editor and two approved links, got {len(grants)} and {len(links)}")
    return actor


def diagnostic(args, cluster, env, issuer, port, path, actor="editor"):
    inherited = actor == "inherited-editor"
    prefix = "inherited-" if inherited else ""
    collect_plans(cluster, "roots", True, args.engine)
    try:
        with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / (prefix + "traced-service.log")):
            offset = cluster.log.stat().st_size
            check_write(args, port, path, issuer.token(actor), "trace-write", False)
        plans = extract_plans(cluster.log, offset)
    finally:
        collect_plans(cluster, "roots", False, args.engine)
    role = "dpp_visible_writer"
    fixed = [
        plan for plan in plans
        if plan["Session User"] == role and "dpp_patch_element" in plan.get("Query Text", "")
    ]
    write_json(args.output / (prefix + "plans.json"), plans)
    if not fixed:
        raise RuntimeError("BENCH-ELEMENT-PLAN missing fixed writer")
    business_tables = PATCH_RELATIONS | {"property_element_payload", "submodel_element_payload"}
    policy_tables = {"abac_policy_rules", "compiled_rule"}
    relationship_tables = {"rebac_grant", "rebac_submodel_link"}
    scans = [
        scan | {"query": plan["Query Text"][:260]}
        for plan in plans
        for scan in costly_scans([plan], business_tables | policy_tables | relationship_tables, maximum=0, roles=[role])
    ]
    scans.sort(key=lambda scan: -scan["rows"])
    business = [scan for scan in scans if scan["relation"] in business_tables]
    rules = [scan for scan in scans if scan["relation"] in policy_tables]
    relationship = [scan for scan in scans if scan["relation"] in relationship_tables]
    if inherited:
        if {scan["relation"] for scan in relationship} != relationship_tables:
            raise RuntimeError("BENCH-ELEMENT-INHERITED missing executed scoped grant or approval plan")
        if relationship[0]["rows"] > 128:
            raise RuntimeError(f"BENCH-ELEMENT-INHERITED expected bounded grants, got {relationship[:3]!r}")
    if not business or business[0]["rows"] > 128:
        raise RuntimeError(f"BENCH-ELEMENT-PLAN expected bounded business-row work, observed {business[:3]!r}")
    return {
        "plans": len(plans),
        "fixed_calls": len(fixed),
        "largest_business_scans": business[:12],
        "largest_policy_scans": rules[:12],
        "largest_relationship_scans": relationship[:12],
    }


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("bin-dir", "source", "output", "postgres-bin"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--engine", choices=("legacy", "protected"), required=True)
    parser.add_argument("--axis", choices=("width", "roots"), required=True)
    parser.add_argument("--size", type=int, required=True)
    parser.add_argument("--inactive-rules", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--plans", action="store_true")
    parser.add_argument("--inherited-plan", action="store_true", help="Add a signed relationship-only PATCH on a Shell with two approved member links.")
    args = parser.parse_args()
    if args.inherited_plan and not args.plans:
        parser.error("--inherited-plan requires --plans")
    if args.size < 1 or args.inactive_rules < 0 or args.plans and args.engine != "protected":
        parser.error("positive size, nonnegative rule count and protected-only plans required")
    args.profiles, args.pool_limit = ["visible"], 0
    return args


def main():
    args = parse_arguments()
    args.output.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix="basyx-dpp-element-") as tmp,
        Cluster(Path(tmp), args.postgres_bin).running() as cluster,
        Issuer().running() as issuer,
    ):
        (cluster.work / "visible.json").write_bytes(json_bytes(policy(args.inactive_rules)))
        (cluster.work / "trust.json").write_bytes(json_bytes([{"issuer": issuer.url, "audience": issuer.audience}]))
        if args.engine == "protected":
            create_dpp_logins(cluster, args.profiles, writer=True)
        identifier, counts = seed(args, cluster)
        if args.engine == "protected":
            configure_dpp_scopes(cluster, "roots", args, writer=True)
        port = available_port()
        element = quote(f"$['{SECTION}']['P000000']", safe="")
        path = f"/v1/dpps/{quote(identifier, safe='')}/elements/{element}"
        env = workers_environment(args, cluster, "roots", "visible", port)
        with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "service.log"):
            report = check_cases(args, cluster, issuer, identifier, port, path)
        report.update(
            engine=args.engine,
            axis=args.axis,
            size=args.size,
            configured_rules=args.inactive_rules + 3,
            shell_count=counts[0],
            addressed_properties=counts[1],
            sql_patch_sha256=file_hash(args.source / "database/patches/1_2_6.sql") if args.engine == "protected" else None,
            dpp_executable_sha256=file_hash(args.bin_dir / "dppapiservice"),
        )
        if args.plans:
            report["diagnostic"] = diagnostic(args, cluster, env, issuer, port, path)
        if args.inherited_plan:
            actor = seed_inherited_editor(cluster, issuer, identifier)
            report["inherited_diagnostic"] = diagnostic(args, cluster, env | {"REBAC_ENABLED": "true"}, issuer, port, path, actor)
        write_json(args.output / "results.json", report)
        print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
