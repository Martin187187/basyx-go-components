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

"""Compare submitted and persisted DPP content Properties using ordinary HTTP."""

import argparse
import datetime
import hashlib
import json
import tempfile
from pathlib import Path

from dpp_fixture import configure_dpp_scopes, create_dpp_logins
from dpp_patch import (
    PATCH_RELATIONS,
    READ_TAG,
    ROUTE,
    WRITE_TAG,
    header,
    patch_policy,
    workers_environment,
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
    archive_harness,
    collect_plans,
    costly_scans,
    extract_plans,
    file_hash,
    json_bytes,
    request,
    write_json,
)

SECTION = "urn:example:semantic:technical-data"


def document(count, section):
    base = header(0)
    base["contentSpecificationIds"] = [section]
    base[section] = {"Retained": "unchanged"} | {
        f"P{i:06d}": f"initial-{i:06d}" for i in range(count)
    }
    patch = {section: {f"P{i:06d}": f"updated-{i:06d}" for i in range(count)}}
    return base, patch


def check_state(got, original, patch, applied):
    section = original["contentSpecificationIds"][0]
    expected = original | {
        section: original[section] | (patch[section] if applied else {})
    }
    expected = expected.copy()
    expected.pop("lastUpdate")
    current = got.copy()
    timestamp = datetime.datetime.fromisoformat(current.pop("lastUpdate"))
    if current != expected:
        raise RuntimeError(
            "BENCH-DPP-COMPOUND-BODY persisted content or retained fields differ"
        )
    return timestamp


def raw_state(cluster, axis, identifier):
    with cluster.connect(axis) as conn:
        return {
            "revisions": conn.run(
                """SELECT kind,identifier,revision FROM resource_revision
                   WHERE identifier=:id OR starts_with(identifier,:prefix)
                   ORDER BY kind COLLATE "C",identifier COLLATE "C" """,
                id=identifier,
                prefix=identifier + "/submodels/",
            ),
            "values": conn.run(
                """SELECT count(*) FILTER(WHERE e.id_short ~ '^P[0-9]{6}$'),
                          count(*) FILTER(WHERE e.id_short ~ '^P[0-9]{6}$'
                            AND p.value_text='updated-'||substring(e.id_short FROM 2)),
                          count(*) FILTER(WHERE e.id_short='Retained' AND p.value_text='unchanged')
                   FROM public.submodel s JOIN public.submodel_element e ON e.submodel_id=s.id
                   JOIN public.property_element p ON p.id=e.id
                   WHERE starts_with(s.submodel_identifier,:prefix)""",
                prefix=identifier + "/submodels/",
            )[0],
        }


def expand_existing_content(cluster, axis, identifier, size):
    with cluster.connect(axis) as conn:
        target = conn.run(
            """SELECT e.submodel_id FROM public.submodel_element e JOIN public.submodel m ON m.id=e.submodel_id
               WHERE starts_with(m.submodel_identifier,:prefix) AND e.id_short='P000000'""",
            prefix=identifier + "/submodels/",
        )[0][0]
        conn.run("BEGIN")
        try:
            conn.run(
                "UPDATE public.submodel_element SET position=:size WHERE submodel_id=:target AND id_short='Retained'",
                size=size,
                target=target,
            )
            added = conn.run(
                """WITH exemplar AS MATERIALIZED (
                    SELECT e.*,p.value_type FROM public.submodel_element e JOIN public.property_element p ON p.id=e.id
                    WHERE e.submodel_id=:target AND e.id_short='P000000' AND e.parent_sme_id IS NULL AND e.model_type=11 AND p.value_type=24
                ), generated AS MATERIALIZED (
                    SELECT nextval(pg_get_serial_sequence('public.submodel_element','id')) AS id,
                           'P'||lpad(n::text,6,'0') AS field,n FROM generate_series(1,CAST(:size AS integer)-1) n
                ), inserted AS (
                    INSERT INTO public.submodel_element(id,submodel_id,root_sme_id,parent_sme_id,position,id_short,category,model_type,idshort_path,depth)
                    SELECT g.id,e.submodel_id,CASE WHEN e.root_sme_id=e.id THEN g.id END,NULL,g.n,g.field,e.category,e.model_type,g.field,e.depth
                    FROM generated g CROSS JOIN exemplar e RETURNING id,id_short
                ), properties AS (
                    INSERT INTO public.property_element(id,value_type,value_text)
                    SELECT i.id,e.value_type,'initial-'||substring(i.id_short FROM 2) FROM inserted i CROSS JOIN exemplar e RETURNING id
                ), payloads AS (
                    INSERT INTO public.submodel_element_payload
                    SELECT (jsonb_populate_record(NULL::public.submodel_element_payload,to_jsonb(p)||jsonb_build_object('submodel_element_id',i.id))).*
                    FROM inserted i CROSS JOIN exemplar e JOIN public.submodel_element_payload p ON p.submodel_element_id=e.id
                )
                SELECT count(*) FROM properties""",
                target=target,
                size=size,
            )[0][0]
            if added != size - 1:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-EXPAND missing native field exemplar"
                )
            conn.run("COMMIT")
        except BaseException:
            conn.run("ROLLBACK")
            raise


def compound_plans(path, offset, size):
    plans = extract_plans(path, offset)
    roles = ("dpp_visible_writer", "dpp_visible_reader")
    signatures = {}
    for role, operation in zip(
        roles, ("dpp_patch_existing_content", "dpp_by_id"), strict=True
    ):
        calls = [
            p
            for p in plans
            if p["Session User"] == role
            and operation in p.get("Query Text", "").lower()
        ]
        if not calls:
            raise RuntimeError(f"BENCH-DPP-COMPOUND-PLAN missing {role} {operation}")
        signatures[operation] = len(calls)
    scans = []
    for plan in plans:
        nodes = costly_scans(
            [plan], PATCH_RELATIONS, maximum=max(128, size + 16), roles=roles
        )
        if nodes:
            signature = plan.get("Query Text", "").strip().splitlines()[0][:220]
            scans.extend(node | {"statement": signature} for node in nodes)
    return {
        "guarded_operations": signatures,
        "plan_count": len(plans),
        "large_business_scans": scans,
    }


def exercise(args, cluster, issuer, size, report):
    axis = "roots"
    original, patch = document(size, args.section)
    identifier = original["digitalProductPassportId"]
    path = ROUTE + identifier
    checked = {}

    def call(name, port, actor, method, url, body=None, etag=None):
        headers = {"If-Match": etag} if etag else {}
        status, data, ms, new_tag = request(
            port, actor, method, url, body, headers, timeout=args.timeout
        )
        checked[name] = {
            "status": status,
            "elapsed_ms": ms,
            "wire_bytes": len(data),
            "etag": new_tag,
        }
        return status, data, new_tag

    provision(cluster, axis, args)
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
        args.output / f"seed-{size}.log",
    ):
        seed = original if not args.expand_seed else document(1, args.section)[0]
        status, body, _ = call("create", port, "", "POST", "/v1/dpps", seed)
        if status != 201:
            raise RuntimeError(f"BENCH-DPP-COMPOUND-CREATE {status}: {body[:250]!r}")
        if args.background_properties:
            background_id = header(1)["digitalProductPassportId"]
            background = document(1, args.section)[0] | header(1)
            status, raw, _ = call(
                "background_create", port, "", "POST", "/v1/dpps", background
            )
            if status != 201:
                raise RuntimeError(
                    f"BENCH-DPP-COMPOUND-BACKGROUND initial ordinary POST returned {status}: {raw[:250]!r}"
                )
            expand_existing_content(
                cluster, axis, background_id, args.background_properties
            )
            if list(raw_state(cluster, axis, background_id)["values"]) != [
                args.background_properties,
                0,
                1,
            ]:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-BACKGROUND unrelated stored data did not match"
                )
        if args.expand_seed:
            expand_existing_content(cluster, axis, identifier, size)
        status, body, prior = call("original_get", port, "", "GET", path)
        if status != 200 or not READ_TAG.fullmatch(prior or ""):
            raise RuntimeError("BENCH-DPP-COMPOUND-GET invalid original response")
        before_time = check_state(json.loads(body), original, patch, False)
    before = raw_state(cluster, axis, identifier)
    if list(before["values"]) != [size, 0, 1]:
        raise RuntimeError("BENCH-DPP-COMPOUND-SEED original stored payload mismatch")
    if args.engine == "protected":
        configure_dpp_scopes(cluster, axis, args, writer=True)
    if args.plans:
        collect_plans(cluster, axis, True, args.engine)
    env = workers_environment(args, cluster, axis, "visible", port)
    editor, reviewer = issuer.token("editor"), issuer.token("reviewer")
    with running_service(
        args.bin_dir / "dppapiservice",
        args.source,
        env,
        port,
        args.output / f"write-{size}.log",
    ):
        denied, _, _ = call("denied", port, reviewer, "PATCH", path, patch, prior)
        if denied != 403 or raw_state(cluster, axis, identifier) != before:
            raise RuntimeError(
                "BENCH-DPP-COMPOUND-DENIAL denied request changed content"
            )
        offset = cluster.log.stat().st_size
        status, body, tag = call("patch", port, editor, "PATCH", path, patch, prior)
        after = raw_state(cluster, axis, identifier)
        if args.expect_gap:
            if status != 503 or after != before:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-GAP expected refusal and identical stored state"
                )
            status, raw, current = call("guarded_get", port, reviewer, "GET", path)
            if args.expect_read:
                if status != 200 or current != prior:
                    raise RuntimeError(
                        f"BENCH-DPP-COMPOUND-GET unexpected protected response {status}: {raw[:250]!r}"
                    )
                check_state(json.loads(raw), original, patch, False)
            elif status != 503:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-GAP expected guarded GET shape refusal"
                )

        else:
            if status != 200 or not WRITE_TAG.fullmatch(tag or ""):
                raise RuntimeError(f"BENCH-DPP-COMPOUND-PATCH {status}: {body[:250]!r}")
            saved = json.loads(body)
            if check_state(saved, original, patch, True) <= before_time or list(
                after["values"]
            ) != [size, size, 1]:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-PERSIST incorrect actual committed values"
                )
            status, body, current = call("updated_get", port, reviewer, "GET", path)
            if (
                status != 200
                or json.loads(body) != saved
                or not READ_TAG.fullmatch(current or "")
                or current == prior
            ):
                raise RuntimeError("BENCH-DPP-COMPOUND-RESULT committed GET differs")
            status, _, _ = call(
                "stale",
                port,
                editor,
                "PATCH",
                path,
                {args.section: {"P000000": "must-stay-updated"}},
                prior,
            )
            if status != 412 or raw_state(cluster, axis, identifier) != after:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-STALE expected unchanged state and 412"
                )
    plan = None
    if args.plans:
        collect_plans(cluster, axis, False, args.engine)
        plan = compound_plans(cluster.log, offset, size)
        write_json(args.output / f"plans-{size}.json", plan)
        if plan["large_business_scans"]:
            raise RuntimeError(
                "BENCH-DPP-COMPOUND-SCAN fixed operation touched excess business rows"
            )
    if args.background_properties and list(
        raw_state(cluster, axis, header(1)["digitalProductPassportId"])["values"]
    ) != [args.background_properties, 0, 1]:
        raise RuntimeError(
            "BENCH-DPP-COMPOUND-BACKGROUND unrelated persisted values changed"
        )
    if args.scope_control:
        env = workers_environment(args, cluster, axis, "observer", port)
        with running_service(
            args.bin_dir / "dppapiservice",
            args.source,
            env,
            port,
            args.output / f"observer-{size}.log",
        ):
            seen, raw, fresh = call("other_scope_get", port, editor, "GET", path)
            if seen != 200 or not READ_TAG.fullmatch(fresh or ""):
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-SCOPE other scope cannot observe shared passport"
                )
            check_state(json.loads(raw), original, patch, not args.expect_gap)
            blocked, _, _ = call(
                "other_scope_patch", port, editor, "PATCH", path, patch, fresh
            )
            if blocked != 403 or raw_state(cluster, axis, identifier) != after:
                raise RuntimeError(
                    "BENCH-DPP-COMPOUND-SCOPE other policy admitted mutation or changed storage"
                )
    report["cases"].append(
        {
            "properties_changed_in_input": size,
            "plan_control": plan,
            "patch_bytes": len(json_bytes(patch)),
            "input_sha256": hashlib.sha256(json_bytes(patch)).hexdigest(),
            "before": before,
            "after": after,
            "requests": checked,
        }
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("bin-dir", "source", "output", "postgres-bin"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--engine", choices=("legacy", "protected"), required=True)
    parser.add_argument("--expect-gap", action="store_true")
    parser.add_argument("--expect-read", action="store_true")
    parser.add_argument(
        "--scope-control",
        action="store_true",
        help="run the same caller in a separate read-only service scope",
    )
    parser.add_argument("--expand-seed", action="store_true")
    parser.add_argument(
        "--plans",
        action="store_true",
        help="separate guarded diagnostic with actual-plan cardinality checks",
    )
    parser.add_argument(
        "--background-properties",
        type=int,
        default=0,
        help="number of unrelated, persisted string Properties in a separate passport",
    )

    parser.add_argument("--revision", required=True)
    parser.add_argument(
        "--section",
        default=SECTION,
        help="semantic ID of the existing selected content member",
    )
    parser.add_argument(
        "--sizes", type=lambda s: [int(v) for v in s.split(",")], default=[12, 120000]
    )
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()
    args.profiles = ["visible", "observer"] if args.scope_control else ["visible"]
    args.pool_limit = 0
    if args.plans and (args.engine != "protected" or args.expect_gap):
        parser.error("plan qualification requires a current guarded mutation profile")
    if args.background_properties < 0 or min(args.sizes) < 1:
        parser.error("size must be positive and unrelated width nonnegative")

    args.output.mkdir(parents=True, exist_ok=True)
    report = {
        "engine": args.engine,
        "revision": args.revision,
        "complete": False,
        "expect_gap": args.expect_gap,
        "seed_mode": "small ordinary POST plus persisted exemplar expansion"
        if args.expand_seed
        else "ordinary POST",
        "section": args.section,
        "workload": "DPP compound content PATCH",
        "client_timeout_s": args.timeout,
        "unrelated_properties": args.background_properties,
        "cases": [],
        "harness": archive_harness(args.output),
        "binaries": {
            name: file_hash(args.bin_dir / name)
            for name in ("basyxconfigurationservice", "dppapiservice")
        },
    }
    write_json(args.output / "results.json", report)
    for size in args.sizes:
        with (
            tempfile.TemporaryDirectory(prefix="dpp-compound-") as tmp,
            Cluster(Path(tmp), args.postgres_bin).running() as cluster,
            Issuer().running() as issuer,
        ):
            report.update(cluster.environment)
            (cluster.work / "trust.json").write_bytes(
                json_bytes([{"issuer": issuer.url, "audience": issuer.audience}])
            )
            (cluster.work / "visible.json").write_bytes(
                json_bytes(patch_policy("visible"))
            )
            if args.scope_control:
                observer = patch_policy("visible")
                observer["AllAccessPermissionRules"]["rules"][0]["ACL"]["RIGHTS"] = [
                    "READ"
                ]
                (cluster.work / "observer.json").write_bytes(json_bytes(observer))
            if args.engine == "protected":
                create_dpp_logins(cluster, args.profiles, writer=True)
            exercise(args, cluster, issuer, size, report)
            write_json(args.output / "results.json", report)
    report["complete"] = True
    write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
