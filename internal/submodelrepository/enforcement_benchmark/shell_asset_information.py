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

import hashlib
import json

from identity import b64
from run import Read, check_read_validator, collect_plans, extract_plans, prepare_read_companion, request, service, timings
from shell_benchmark import TARGET, arguments, check_grants, read_rule, rows_examined, run, seed_shells

PATH = f"/shells/{b64(TARGET.encode())}/asset-information"
PROFILES = ("visible", "hidden", "subject", "union", "parent-and-subject", "restored")
FRAGMENT = "$aas#assetInformation.specificAssetIds[]"
SUBJECT = "specific_asset_id_external_subject_id_reference"
SUPPLEMENTAL = "specific_asset_id_supplemental_semantic_id_reference"
RELATIONS = (
    "specific_asset_id", "specific_asset_id_payload", SUBJECT, SUBJECT + "_key", SUBJECT + "_payload",
    SUPPLEMENTAL, SUPPLEMENTAL + "_key", SUPPLEMENTAL + "_payload",
)


def policy():
    rules = []
    for actor, suffix in (("visible", None), ("hidden", ""), ("subject", ".externalSubjectId"),
                          ("union", ".externalSubjectId"), ("union", ".externalSubjectId.keys[]"),
                          ("parent-and-subject", ""), ("parent-and-subject", ".externalSubjectId"),
                          ("restored", ""), ("restored", ".externalSubjectId"), ("restored", None)):
        rule = read_rule(actor, PATH)
        if suffix is not None:
            rule["FILTER"] = {"FRAGMENT": FRAGMENT + suffix, "CONDITION": {"$boolean": False}}
        rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


def seed_decorations(conn, roots, total):
    series = " FROM generate_series(CAST(:lo AS integer),CAST(:hi AS integer)) n"
    for start in range(1, total + 1, 4000):
        batch = {"lo": start, "hi": min(start + 3999, total)}
        conn.run(
            """INSERT INTO specific_asset_id(id,asset_information_id,position,name,value)
               SELECT n,least(n,:roots),greatest(n-CAST(:roots AS integer),0),'serial','S'||n""" + series,
            **batch, roots=roots,
        )
        conn.run(
            """INSERT INTO specific_asset_id_payload(specific_asset_id,semantic_id_payload)
               SELECT n,jsonb_build_object('type','ExternalReference','keys',jsonb_build_array(
                   jsonb_build_object('type','GlobalReference','value','urn:semantic:'||n)))""" + series,
            **batch,
        )
        conn.run(f"INSERT INTO {SUBJECT}(id,type) SELECT n,0" + series, **batch)
        conn.run(f"INSERT INTO {SUPPLEMENTAL}(id,specific_asset_id_id,position,type) SELECT n,n,0,0" + series, **batch)
        for table, tag in ((SUBJECT, "subject"), (SUPPLEMENTAL, "supplemental")):
            conn.run(f"INSERT INTO {table}_key(reference_id,position,type,value) SELECT n,0,11,'urn:{tag}:'||n" + series, **batch)


def seed(cluster, axis, size):
    roots = size if axis == "roots" else 1
    width = size if axis == "width" else 4
    total = roots + width - 1
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        seed_shells(conn, roots)
        seed_decorations(conn, roots, total)
        conn.run("RESET enable_seqscan")
        for table in ("aas", "aas_payload", "asset_information", "resource_revision", *RELATIONS):
            conn.run("ANALYZE " + table)
        counts = conn.run(
            """SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM specific_asset_id),
                      (SELECT count(*) FROM specific_asset_id WHERE asset_information_id=:id)""", id=roots,
        )[0]
        if list(counts) != [roots, total, width]:
            raise RuntimeError(f"BENCH-ASSET-FIXTURE unexpected Shell or asset counts {counts}")
        for table in ("specific_asset_id_payload", SUBJECT, SUBJECT + "_key", SUPPLEMENTAL, SUPPLEMENTAL + "_key"):
            if conn.run("SELECT count(*) FROM " + table)[0][0] != total:
                raise RuntimeError("BENCH-ASSET-FIXTURE incomplete decoration table " + table)
    return roots, width


def reference(kind, index):
    return {"type": "ExternalReference", "keys": [{"type": "GlobalReference", "value": f"urn:{kind}:{index}"}]}


def read_for(actor, roots, width, engine):
    body = {"assetKind": "Instance", "globalAssetId": f"urn:benchmark:asset:{roots}"}
    subject_visible = actor != "subject" and (engine == "legacy" or actor not in ("union", "parent-and-subject"))
    if actor != "hidden":
        ids = []
        for n in range(roots, roots + width):
            item = {"name": "serial", "value": f"S{n}", "semanticId": reference("semantic", n),
                    "supplementalSemanticIds": [reference("supplemental", n)]}
            if subject_visible:
                item["externalSubjectId"] = reference("subject", n)
            ids.append(item)
        body["specificAssetIds"] = ids
    return Read("GET", PATH, None, body)


def trace_reads(args, cluster, axis, issuer, rules, width):
    collect_plans(cluster, axis, True, args.engine)
    nested = width <= 128 or tuple(args.profile) == ("hidden",)
    detailed = width >= 1024 and tuple(args.profile) == ("visible",)
    if args.engine == "protected" and not nested:
        with cluster.connect(axis) as conn:
            setting = "auto_explain.log_min_duration TO '2ms'" if detailed else "auto_explain.log_nested_statements TO 'off'"
            conn.run("ALTER DATABASE " + axis + " SET " + setting)
    with service(args, cluster, axis, issuer, rules, axis + "-trace", False) as port:
        for actor in args.profile:
            offset = cluster.log.stat().st_size
            read_for(actor, args.size if axis == "roots" else 1, width, args.engine).verified(port, issuer.token(actor))
            plans = extract_plans(cluster.log, offset)
            path = args.output / f"{axis}-{actor}.json"
            path.write_text(json.dumps(plans, default=str))
            if args.engine != "protected":
                yield actor, None
                continue
            if not any(p.get("Session User") == "sm_protected" and
                       "read_shell_asset_information" in p.get("Query Text", "") for p in plans):
                raise RuntimeError("BENCH-ASSET-TRACE protected Shell operation missing")
            counts = rows_examined(plans, RELATIONS) if nested else None
            if counts and actor in ("subject", "union", "parent-and-subject"):
                if any(counts[table] for table in (SUBJECT, SUBJECT + "_key", SUBJECT + "_payload")):
                    raise RuntimeError(f"BENCH-ASSET-SUBJECT masked subject relations visited: {counts}")
            if counts and (actor == "hidden" or axis == "roots" and args.size > 100000):
                ceiling = 0 if actor == "hidden" else 32
                if max(counts.values()) > ceiling:
                    raise RuntimeError(f"BENCH-ASSET-PLAN {path.name} {counts}")
            yield actor, counts


def evidence(args, cluster, axis, issuer, roots, width):
    rules = policy()
    if args.engine == "protected":
        prepare_read_companion(args, cluster, axis, issuer, rules, "assets-" + axis, False)
        check_grants(cluster, axis, ("asset_information", "thumbnail_file_element", *RELATIONS))
    rows = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        if request(port, issuer.token("ungranted"), path=PATH)[0] != 403:
            raise RuntimeError("BENCH-ASSET-DENIAL expected 403")
        for actor in args.profile:
            read = read_for(actor, roots, width, args.engine)
            token = issuer.token(actor)
            read.verified(port, token)
            expected = json.dumps(read.want, sort_keys=True, separators=(",", ":")).encode()
            conditional = check_read_validator(port, token, read, len(expected))
            for concurrency in args.concurrency:
                rows.append(dict(axis=axis, roots=roots, target_width=width, actor=actor,
                                 response_sha256=hashlib.sha256(expected).hexdigest(),
                                 response_bytes=len(expected), conditional_get=conditional,
                                 **timings(port, token, read, concurrency, args.samples, 1)))
    counts = dict(trace_reads(args, cluster, axis, issuer, rules, width))
    for row in rows:
        row["decoration_rows_examined"] = counts[row["actor"]]
    return rows


if __name__ == "__main__":
    run(arguments("shell-asset", PROFILES), __file__, seed, evidence)
