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

"""Verify genuine compressed passport creation and its complete independently authorized read."""

import argparse
import datetime
import gzip
import hashlib
import http.client
import json
import tempfile
import time
from pathlib import Path

from dpp_compound_patch import SECTION, document, raw_state
from dpp_fixture import configure_dpp_scopes, create_dpp_logins
from dpp_patch import (
    READ_TAG,
    ROUTE,
    WRITE_TAG,
    header,
    patch_policy,
    workers_environment,
)
from fixture import Cluster, available_port, provision, running_service
from identity import Issuer, b64
from run import archive_harness, file_hash, json_bytes, request, write_json


def create_policy(allow):
    policy = patch_policy("visible")
    rule = policy["AllAccessPermissionRules"]["rules"][0]
    rule["ACL"]["RIGHTS"] = ["CREATE"] if allow else ["READ"]
    rule["OBJECTS"] = [{"ROUTE": "/v1/dpps"}]
    return policy


def require_status(response, status):
    actual, raw, milliseconds, etag = response
    if actual != status:
        raise RuntimeError(
            f"BENCH-DPP-CREATE-STATUS expected {status}, got {actual}: {raw[:250]!r}"
        )
    return json.loads(raw), {
        "status": actual,
        "elapsed_ms": milliseconds,
        "bytes": len(raw),
        "etag": etag,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def creator_scope(conn, args, scope):
    if args.engine == "protected":
        conn.run(
            """SELECT set_config('search_path',quote_ident(schema_name)||',pg_catalog',false)
               FROM basyx_enforcement.relationship_scope WHERE scope_name=:scope""",
            scope="dpp_" + scope,
        )


def grant_creation(cluster, axis, args, issuer):
    actor = "editor"
    key = "user:" + b64(issuer.encode()) + "." + b64(actor.encode())
    with cluster.connect(axis) as conn:
        creator_scope(conn, args, "visible")
        for family in ("aas", "submodel"):
            conn.run(
                """INSERT INTO rebac_grant(object_key,object_type,relation,subject_type,subject_key,subject_issuer,subject_name,created_by)
                   VALUES(:target,'repository','creator','user',:key,:issuer,:subject,'benchmark-fixture')""",
                target="repository:" + family,
                key=key,
                issuer=issuer,
                subject=actor,
            )


def created_access(cluster, axis, args, identifier, issuer, member_count):
    with cluster.connect(axis) as conn:
        creator_scope(conn, args, "visible")
        key = "user:" + b64(issuer.encode()) + "." + b64(b"editor")
        owners = conn.run(
            """SELECT g.object_type,r.revision FROM rebac_grant g
               JOIN rebac_object_revision r ON r.object_key=g.object_key
               WHERE subject_key=:key AND relation='owner' AND created_by=:key
               AND (g.object_uuid IN (SELECT auth_uuid FROM public.aas WHERE aas_id=:id)
                OR g.object_uuid IN (SELECT auth_uuid FROM public.submodel WHERE starts_with(submodel_identifier,:id||'/submodels/')))
               ORDER BY g.object_type,r.revision""",
            key=key,
            id=identifier,
        )
        links = conn.run(
            """SELECT count(*) FROM rebac_submodel_link l
               JOIN public.aas a ON a.auth_uuid=l.aas_uuid
               JOIN public.submodel s ON s.auth_uuid=l.submodel_uuid
               WHERE a.aas_id=:id AND starts_with(s.submodel_identifier,:id||'/submodels/') AND l.approved_by=:key""",
            key=key,
            id=identifier,
        )[0][0]
    if (
        owners != [["aas", 1]] + [["submodel", 2]] * member_count
        or links != member_count
    ):
        raise RuntimeError(
            "BENCH-DPP-CREATE-ACCESS inconsistent owner or approved inheritance"
        )
    return {"owner_revisions": owners, "approved_links": links}


def create_document(args):
    if args.specifications is None:
        submitted, _ = document(args.properties, args.section)
        return submitted, {
            "properties_including_sentinel": len(submitted[args.section])
        }
    submitted = header(0)
    submitted["contentSpecificationIds"] = [
        f"urn:spec:{index % 4096:06d}" for index in range(args.specifications)
    ]
    return submitted, {"submitted_specification_ids": args.specifications}


def stored_specifications(cluster, axis, identifier, values):
    with cluster.connect(axis) as conn:
        counts = conn.run(
            """SELECT count(*), count(child.id),
                      count(pro.id) FILTER (WHERE child.root_sme_id=parent.id AND child.depth=1
                        AND child.idshort_path='contentSpecificationIds['||child.position::text||']'
                        AND coalesce(child.id_short,'')='' AND pro.value_type=24
                        AND sem.value='https://admin-shell.io/idta/cds/contentSpecificationId/1'),
                      coalesce(string_agg(pro.value_text,chr(31) ORDER BY child.position),'')
               FROM public.submodel sm JOIN public.submodel_element parent ON parent.submodel_id=sm.id
                   AND parent.parent_sme_id IS NULL AND parent.id_short='contentSpecificationIds'
               JOIN public.submodel_element_list list ON list.id=parent.id
                   AND list.order_relevant=false AND list.type_value_list_element=10 AND list.value_type_list_element=24
               LEFT JOIN public.submodel_element child ON child.parent_sme_id=parent.id AND child.submodel_id=sm.id
               LEFT JOIN public.property_element pro ON pro.id=child.id
               LEFT JOIN public.submodel_element_semantic_id_reference_key sem ON sem.reference_id=child.id AND sem.position=0
               WHERE sm.submodel_identifier=:metadata""",
            metadata=identifier + "/submodels/DppMetadata",
        )[0]
    if counts[:3] != [len(values)] * 3 or counts[3] != chr(31).join(values):
        raise RuntimeError(
            "BENCH-DPP-CREATE-SPECIFICATIONS stored List, order or child semantics differ"
        )
    return {
        "typed_members": counts[2],
        "ordered_value_sha256": hashlib.sha256(counts[3].encode()).hexdigest(),
    }


def run_create(args, cluster, issuer, report):
    axis = "roots"
    port = available_port()
    record = args.output / "submitted.json.gz"
    submitted, shape = create_document(args)
    member_count = 2 if args.specifications is None else 1
    wire = json_bytes(submitted)
    record.write_bytes(gzip.compress(wire, mtime=0))
    report.update(
        input_bytes=len(wire),
        input_sha256=hashlib.sha256(wire).hexdigest(),
        **shape,
    )
    write_json(args.output / "results.json", report)
    for profile in args.profiles:
        (cluster.work / (profile + ".json")).write_bytes(
            json_bytes(
                create_policy(profile == "visible" and not args.relationship_creator)
            )
        )
    (cluster.work / "trust.json").write_bytes(
        json_bytes([{"issuer": issuer.url, "audience": issuer.audience}])
    )
    if args.engine == "protected":
        create_dpp_logins(cluster, args.profiles, writer=True)
    provision(cluster, axis, args)
    if args.engine == "protected":
        configure_dpp_scopes(cluster, axis, args, writer=True)
    if args.relationship_creator:
        grant_creation(cluster, axis, args, issuer.url)
    identifier = submitted["digitalProductPassportId"]
    editor = issuer.token("editor")
    reviewer = issuer.token("reviewer")
    for profile in reversed(args.profiles):
        env = workers_environment(args, cluster, axis, profile, port)
        if args.relationship_creator:
            env["REBAC_ENABLED"] = "true"
        if args.server_write_timeout:
            env["SERVER_WRITE_TIMEOUT_SECONDS"] = str(args.server_write_timeout)
        with running_service(
            args.bin_dir / "dppapiservice",
            args.source,
            env,
            port,
            args.output / (profile + ".log"),
        ):
            if profile == "observer":
                _, report["scope_denial"] = require_status(
                    request(
                        port,
                        editor,
                        "POST",
                        "/v1/dpps",
                        submitted,
                        timeout=args.timeout,
                    ),
                    403,
                )
                if raw_state(cluster, axis, identifier)["revisions"]:
                    raise RuntimeError(
                        "BENCH-DPP-CREATE-SCOPE denied create changed members"
                    )
                continue
            created, report["create"] = require_status(
                request(
                    port, editor, "POST", "/v1/dpps", submitted, timeout=args.timeout
                ),
                201,
            )
            if created != {
                "digitalProductPassportId": identifier
            } or not WRITE_TAG.fullmatch(report["create"]["etag"] or ""):
                raise RuntimeError(
                    "BENCH-DPP-CREATE-RESPONSE invalid created resource or validator"
                )
            write_json(args.output / "results.json", report)
            saved, report["get"] = require_status(
                request(port, reviewer, path=ROUTE + identifier, timeout=args.timeout),
                200,
            )
            stored_time = datetime.datetime.fromisoformat(saved.pop("lastUpdate"))
            if stored_time != datetime.datetime.fromisoformat(
                submitted.pop("lastUpdate")
            ):
                raise RuntimeError("BENCH-DPP-CREATE-TIME stored timestamp changed")
            if args.specifications == 0:
                submitted.pop("contentSpecificationIds")
            if saved != submitted or not READ_TAG.fullmatch(
                report["get"]["etag"] or ""
            ):
                raise RuntimeError(
                    "BENCH-DPP-CREATE-READ stored document differs from submitted fields"
                )
            if args.relationship_creator:
                owned, report["owner_get"] = require_status(
                    request(
                        port, editor, path=ROUTE + identifier, timeout=args.timeout
                    ),
                    200,
                )
                if (
                    datetime.datetime.fromisoformat(owned.pop("lastUpdate"))
                    != stored_time
                    or owned != saved
                    or report["owner_get"]["etag"] != report["get"]["etag"]
                    or report["owner_get"]["sha256"] != report["get"]["sha256"]
                ):
                    raise RuntimeError(
                        "BENCH-DPP-CREATE-OWNERREAD creator received a different passport"
                    )
                report["relationships"] = created_access(
                    cluster, axis, args, identifier, issuer.url, member_count
                )
            report["native"] = raw_state(cluster, axis, identifier)
            expected = (
                [args.properties, 0, 1] if args.specifications is None else [0, 0, 0]
            )
            if args.specifications is not None:
                report["native"]["specifications"] = stored_specifications(
                    cluster, axis, identifier, saved.get("contentSpecificationIds", [])
                )
            if (
                list(report["native"]["values"]) != expected
                or len(report["native"]["revisions"]) != member_count + 1
            ):
                raise RuntimeError(
                    "BENCH-DPP-CREATE-PERSIST stored values or revision membership differ"
                )
    report["complete"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("bin-dir", "source", "output", "postgres-bin"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--engine", choices=("legacy", "protected"), required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--scope-control", action="store_true")
    parser.add_argument(
        "--relationship-creator",
        action="store_true",
        help="use repository creator grants with no ABAC CREATE rule",
    )
    shape = parser.add_mutually_exclusive_group()
    shape.add_argument("--properties", type=int, default=120000)
    shape.add_argument(
        "--specifications",
        type=int,
        help="submit this many ordered metadata List items with no content section",
    )
    parser.add_argument("--section", default=SECTION)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument(
        "--server-write-timeout",
        type=int,
        default=0,
        help="explicit service write deadline in seconds; zero retains the normal setting",
    )
    args = parser.parse_args()
    if args.specifications is not None and args.specifications < 0:
        parser.error("--specifications must be nonnegative")
    if args.properties < 1 or args.timeout < 1:
        parser.error("--properties and --timeout must be positive")
    if args.relationship_creator and args.scope_control and args.engine == "legacy":
        parser.error(
            "legacy relationship grants are global; use the protected engine for a simultaneous scope control"
        )
    args.profiles = ["visible", "observer"] if args.scope_control else ["visible"]
    args.pool_limit = 0
    args.output.mkdir(parents=True, exist_ok=True)
    report = {
        "engine": args.engine,
        "revision": args.revision,
        "complete": False,
        "relationship_creator": args.relationship_creator,
        "timeout_s": args.timeout,
        "service_write_timeout_override_s": args.server_write_timeout,
        "harness": archive_harness(args.output),
        "binaries": {
            name: file_hash(args.bin_dir / name)
            for name in ("dppapiservice", "basyxconfigurationservice")
        },
    }
    with (
        tempfile.TemporaryDirectory(prefix="dpp-ordinary-create-") as tmp,
        Cluster(Path(tmp), args.postgres_bin).running() as cluster,
        Issuer().running() as issuer,
    ):
        report.update(cluster.environment)
        began = time.monotonic()
        try:
            run_create(args, cluster, issuer, report)
        except TimeoutError:
            report.update(timed_out=True, timeout_lower_bound_s=args.timeout)
            raise
        except (http.client.HTTPException, OSError) as exc:
            report["transport_error"] = type(exc).__name__
            report["elapsed_before_error_s"] = time.monotonic() - began
            raise
        finally:
            write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
