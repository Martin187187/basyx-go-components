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

import argparse
import gzip
import hashlib
import json
import pathlib
import tempfile

from fixture import (
    Cluster,
    MODEL,
    VALUE,
    extend_roots,
    extend_width,
    grow,
    has_inline_owner,
    migrate,
    provision,
    provision_runtime,
)
from identity import Issuer, b64
from run import (
    BUSINESS_RELATIONS,
    collect_plans,
    costly_scans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    write_json,
)


def arguments():
    parser = argparse.ArgumentParser(
        description="Compare direct Submodel DELETE, scope cleanup and retained revisions."
    )
    for name in ("source", "postgres-bin", "bin-dir", "output"):
        parser.add_argument("--" + name, required=True, type=pathlib.Path)
    parser.add_argument("--engine", choices=("normal", "protected"), required=True)
    parser.add_argument(
        "--axis", choices=("roots", "width"), nargs="+", default=["roots", "width"]
    )
    parser.add_argument("--size", type=int, default=120001)
    parser.add_argument(
        "--grants",
        type=int,
        default=4,
        help="Additional grants on the deleted identity in each scope",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=3,
        help="Successful requests per authority and axis",
    )
    parser.add_argument(
        "--trace-sparse",
        action="store_true",
        help="Trace successful roots-axis DELETEs in a separate diagnostic run",
    )
    args = parser.parse_args()
    if args.size < 1 or args.grants < 0 or args.samples < 1:
        parser.error("size/samples must be positive and grants nonnegative")
    for name in ("source", "postgres_bin", "bin_dir", "output"):
        setattr(args, name, getattr(args, name).resolve())
    args.control_grants, args.controller_mode, args.recording = (
        "restricted" if args.engine == "protected" else "development",
        "follower",
        "off",
    )
    args.operation, args.service_executable = "delete", "submodelrepositoryservice"
    return args


def delete_policy():
    return {
        "AllAccessPermissionRules": {
            "rules": [
                {
                    "ACL": {
                        "RIGHTS": ["DELETE"],
                        "ACCESS": "ALLOW",
                        "ATTRIBUTES": [{"CLAIM": "sub"}],
                    },
                    "OBJECTS": [{"ROUTE": "/submodels/*"}],
                    "FORMULA": {
                        "$and": [
                            {
                                "$eq": [
                                    {"$attribute": {"CLAIM": "sub"}},
                                    {"$strVal": "eraser"},
                                ]
                            },
                            {
                                "$eq": [
                                    {"$field": "$sme.Reading#value"},
                                    {"$strVal": VALUE},
                                ]
                            },
                        ]
                    },
                    "FILTER": {
                        "FRAGMENT": "$sme#value",
                        "CONDITION": {"$boolean": False},
                    },
                }
            ]
        }
    }


def select_scope(conn, scope):
    if scope is None:
        return
    rows = conn.run(
        """SELECT set_config('search_path',quote_ident(schema_name)||',public,pg_catalog',false)
        FROM basyx_enforcement.relationship_scope WHERE scope_name=:scope""",
        scope=scope,
    )
    if len(rows) != 1:
        raise RuntimeError("BENCH-DELETE-SCOPE missing test scope")


def grant_rows(conn, scope, uid, issuer, count):
    select_scope(conn, scope)
    subject = "peer-owner" if scope == "independent" else "owner"
    key = "user:" + b64(issuer.encode()) + "." + b64(subject.encode())
    conn.run(
        """INSERT INTO rebac_grant(object_key,object_type,object_uuid,relation,subject_type,subject_key,
          subject_issuer,subject_name,created_by)
        SELECT 'submodel:'||CAST(:uid AS text),'submodel',CAST(:uid AS uuid),
               CASE WHEN n=0 THEN 'owner' ELSE 'viewer' END,'user',
               CASE WHEN n=0 THEN CAST(:key AS text) ELSE 'fixture:'||n END,:issuer,
               CASE WHEN n=0 THEN CAST(:subject AS text) ELSE 'other:'||n END,'fixture'
          FROM generate_series(0,CAST(:count AS int)) n""",
        uid=uid,
        key=key,
        issuer=issuer,
        subject=subject,
        count=count,
    )
    conn.run(
        """INSERT INTO rebac_invitation(id,token_hash,object_key,object_type,object_uuid,relation,expires_at,max_uses,created_by)
        VALUES(gen_random_uuid(),sha256(convert_to(CAST(:uid AS text),'UTF8')),'submodel:'||CAST(:uid AS text),
          'submodel',CAST(:uid AS uuid),'viewer',now()+interval '1 day',1,'fixture')""",
        uid=uid,
    )
    conn.run(
        "INSERT INTO rebac_object_revision(object_key,revision) VALUES('submodel:'||CAST(:uid AS text),1)",
        uid=uid,
    )


def target(cluster, axis, args, scopes, issuer, first):
    with cluster.connect(axis) as conn:
        if not first:
            owners = (
                (",policy_submodel_id", ",submodel_id")
                if has_inline_owner(conn, "public.property_element")
                else ("", "")
            )
            conn.run("SET enable_seqscan=off")
            if axis == "roots":
                extend_roots(conn, 1, 1, 1, owners)
            else:
                for start in range(1, args.size + 1, 25000):
                    extend_width(conn, start, min(args.size, start + 24999), owners)
            conn.run("RESET enable_seqscan")
        uid = str(
            conn.run(
                "SELECT auth_uuid FROM public.submodel WHERE submodel_identifier=:id",
                id=MODEL,
            )[0][0]
        )
        for scope in scopes:
            grant_rows(conn, scope, uid, issuer, args.grants)
        conn.run("ANALYZE")
    return uid


def verify_commit(cluster, axis, args, scopes, uid):
    remaining = args.size - 1 if axis == "roots" else 0
    with cluster.connect(axis) as conn:
        counts = conn.run(
            """SELECT (SELECT count(*) FROM submodel WHERE submodel_identifier=:id),
            (SELECT count(*) FROM submodel),(SELECT count(*) FROM property_element),
            (SELECT count(*) FROM resource_revision WHERE kind='submodel' AND identifier=:id)""",
            id=MODEL,
        )[0]
        if list(counts) != [0, remaining, remaining, 1]:
            raise RuntimeError(
                f"BENCH-DELETE-COMMIT incorrect business counts {counts}"
            )
        for scope in scopes:
            select_scope(conn, scope)
            rows = conn.run(
                """SELECT (SELECT count(*) FROM rebac_grant WHERE object_uuid=CAST(:uid AS uuid)),
                (SELECT count(*) FROM rebac_invitation WHERE object_uuid=CAST(:uid AS uuid)),
                (SELECT count(*) FROM rebac_object_revision WHERE object_key='submodel:'||CAST(:uid AS text))""",
                uid=uid,
            )[0]
            if any(rows):
                raise RuntimeError(
                    f"BENCH-DELETE-CLEANUP stale relationships in {scope}"
                )


def measure(args, cluster, axis, issuer, report):
    provision(cluster, axis, args)
    grow(cluster, axis, 0, args.size, VALUE, 1, 0, 0)
    guarded = args.engine == "protected"
    scopes = ["submodelrepositoryservice", "independent"] if guarded else [None]
    if guarded:
        migrate(
            cluster,
            axis,
            args,
            issuer.url,
            additional_scopes=[{"name": "independent", "logins": ["sm_delete_peer"]}],
        )
    rules = delete_policy()
    prepare_read_companion(args, cluster, axis, issuer, rules, "delete-" + axis, True)
    path = "/submodels/" + b64(MODEL.encode())
    tracing = args.trace_sparse and axis == "roots"
    if tracing:
        collect_plans(cluster, axis, True, args.engine)
    with service(args, cluster, axis, issuer, rules, axis, True) as port:
        first = True
        for actor in ("eraser", "owner"):
            for sample in range(args.samples):
                uid = target(cluster, axis, args, scopes, issuer.url, first)
                first = False
                for denied in ("outsider", "peer-owner"):
                    status, _, _, _ = request(
                        port, issuer.token(denied), "DELETE", path
                    )
                    if status != 403:
                        raise RuntimeError(
                            f"BENCH-DELETE-DENY {denied} returned {status}"
                        )
                status, _, _, _ = request(
                    port,
                    issuer.token(actor),
                    "DELETE",
                    path,
                    headers={"If-Match": '"stale"'},
                    timeout=600,
                )
                if status != 412:
                    raise RuntimeError(
                        f"BENCH-DELETE-PRECONDITION expected 412, got {status}"
                    )
                offset = cluster.log.stat().st_size if tracing else 0
                status, body, elapsed, etag = request(
                    port,
                    issuer.token(actor),
                    "DELETE",
                    path,
                    headers={"If-Match": "*"},
                    timeout=600,
                )
                if (status, body, etag) != (204, b"", None):
                    raise RuntimeError(
                        f"BENCH-DELETE-RESPONSE invalid response {status}: {body[:250]!r}"
                    )
                if tracing:
                    save_delete_plans(args, cluster, actor, sample, offset, report)
                verify_commit(cluster, axis, args, scopes, uid)
                report["requests"].append(
                    dict(
                        axis=axis,
                        authority=actor,
                        elapsed_ms=elapsed,
                        properties_deleted=args.size if axis == "width" else 1,
                        unrelated_properties=args.size - 1 if axis == "roots" else 0,
                        grants_deleted=(1 + args.grants) * len(scopes),
                        invitations_deleted=len(scopes),
                    )
                )
                write_json(args.output / "results.json", report)


def save_delete_plans(args, cluster, actor, sample, offset, report):
    plans = extract_plans(cluster.log, offset, compact_constraints=True)
    role = "sm_protected_writer" if args.engine == "protected" else "bench"
    payload = [p for p in plans if p["Session User"] == role]
    if not payload:
        raise RuntimeError(f"BENCH-DELETE-TRACE missing {role} plan")
    with gzip.open(args.output / f"{actor}-{sample}-plans.json.gz", "wt") as output:
        json.dump(payload, output)
    report.setdefault("plans", []).append(
        dict(
            actor=actor,
            sample=sample,
            role=role,
            statements=len(payload),
            costly_business_scans=costly_scans(
                payload, BUSINESS_RELATIONS | {"file_data"}, roles=(role,)
            ),
        )
    )


def main():
    args = arguments()
    args.output.mkdir(parents=True, exist_ok=False)
    report = dict(
        engine=args.engine,
        complete=False,
        requests=[],
        size=args.size,
        samples=args.samples,
        grants_per_scope=args.grants + 1,
        source_sha256={},
        binary_sha256={},
    )
    for path in (
        pathlib.Path(__file__),
        args.source / "go.mod",
        *sorted((args.source / "database" / "patches").glob("*.sql")),
    ):
        with path.open("rb") as f:
            report["source_sha256"][path.name] = hashlib.file_digest(
                f, "sha256"
            ).hexdigest()
    for name in ("basyxconfigurationservice", "submodelrepositoryservice"):
        with (args.bin_dir / name).open("rb") as f:
            report["binary_sha256"][name] = hashlib.file_digest(f, "sha256").hexdigest()
    with (
        tempfile.TemporaryDirectory(prefix="basyx-delete-") as directory,
        Issuer().running() as issuer,
    ):
        with Cluster(pathlib.Path(directory), args.postgres_bin).running() as cluster:
            report.update(cluster.environment)
            if args.engine == "protected":
                provision_runtime(cluster, True, True, False, True, True)
                with cluster.connect("postgres") as conn:
                    cluster.create_login(conn, "sm_delete_peer")
            for axis in args.axis:
                measure(args, cluster, axis, issuer, report)
    report["complete"] = True
    write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
