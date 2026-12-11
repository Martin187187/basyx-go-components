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
from shell_benchmark import TARGET, arguments, check_grants, read_rule, rows_examined, run, seed_shells
from run import (
    Read,
    check_reference_etag,
    collect_plans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    timings,
)

RELATIONS = ("aas_submodel_reference", "aas_submodel_reference_key", "aas_submodel_reference_payload")
PATH = f"/shells/{b64(TARGET.encode())}/submodel-refs"


def rule(actor, condition=None, match=None, fragment="$aas#submodels[]"):
    value = read_rule(actor, PATH)
    if condition is not None:
        value["FILTER"] = {"FRAGMENT": fragment, "CONDITION": condition}
        if match is not None:
            value["FILTER"]["MATCH"] = match
    return value


def policy():
    rules = [rule("whole"), rule("hidden", {"$boolean": False})]
    for key in ("urn:visible:A", "urn:visible:B"):
        condition = {"$eq": [{"$field": "$aas#submodels[].keys[].value"}, {"$strVal": key}]}
        rules.append(rule("selected", condition, True))
        fragment = "$aas#submodels[]" if key == "urn:visible:A" else "$aas#submodels[].keys[]"
        rules.extend([rule("mixed", condition, True, fragment), rule("restored", condition, True, fragment)])
    rules.extend([rule("restored"), rule("split-hidden", {"$boolean": False}),
                  rule("split-hidden", {"$boolean": False}, fragment="$aas#submodels[].keys[]")])
    owner = {"$eq": [{"$field": "$aas#submodels[].keys[].value"}, {"$strVal": "urn:visible:A"}]}
    shared = {"$eq": [{"$field": "$aas#submodels[].keys[].value"}, {"$strVal": "urn:fixture:shared"}]}
    rules.extend([rule("owner", owner, False), rule("shared", shared, True)])
    return {"AllAccessPermissionRules": {"rules": rules}}


def seed_references(conn, roots, width, total):
    for start in range(1, total + 1, 8000):
        end = min(start + 7999, total)
        conn.run(
            """INSERT INTO aas_submodel_reference(id,aas_id,position,type)
               SELECT n,least(n,:roots),greatest(n-CAST(:roots AS integer),0),1
               FROM generate_series(CAST(:lo AS integer),CAST(:hi AS integer)) n""",
            lo=start, hi=end, roots=roots,
        )
        conn.run(
            """INSERT INTO aas_submodel_reference_key(reference_id,position,type,value)
               SELECT n,0,20,CASE WHEN n=:first THEN 'urn:visible:A'
                             WHEN n=:second THEN 'urn:visible:B'
                             WHEN n=:last OR (n<:owner AND n%2=0) THEN 'urn:fixture:shared'
                             ELSE 'urn:fixture:'||n END
               FROM generate_series(CAST(:lo AS integer),CAST(:hi AS integer)) n""",
            lo=start, hi=end, first=roots + width - 3, second=roots + width - 2,
            owner=roots, last=total,
        )
        conn.run(
            """INSERT INTO aas_submodel_reference_payload(reference_id,parent_reference_payload)
               SELECT reference_id,jsonb_build_object('type','ModelReference','keys',
                   jsonb_build_array(jsonb_build_object('type','Submodel','value',value)))
               FROM aas_submodel_reference_key WHERE reference_id BETWEEN :lo AND :hi""",
            lo=start, hi=end,
        )


def seed(cluster, axis, size):
    roots = size if axis == "roots" else 1
    width = 4 if axis == "roots" else size
    total = roots + width - 1
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        seed_shells(conn, roots)
        seed_references(conn, roots, width, total)
        conn.run("RESET enable_seqscan")
        for table in (
            "aas", "aas_payload", "asset_information", "aas_submodel_reference", "aas_submodel_reference_payload",
            "aas_submodel_reference_key", "resource_revision",
        ):
            conn.run("ANALYZE " + table)
        counts = conn.run(
            """SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM aas_submodel_reference),
                      (SELECT count(*) FROM aas_submodel_reference WHERE aas_id=:id)""", id=roots,
        )[0]
        if list(counts) != [roots, total, width]:
            raise RuntimeError(f"BENCH-SHELLPAGE-FIXTURE unexpected counts {counts}")
    return roots, width


def read_for(actor, roots, width, second, engine):
    first = roots + width - 3
    next_id = first + 1
    identifier = cursor = None
    if actor in ("whole", "owner", "restored") or engine == "legacy" and actor in ("mixed", "split-hidden"):
        identifier = f"urn:fixture:{roots}"
        cursor = roots + 1
    elif actor in ("selected", "mixed"):
        identifier = "urn:visible:B" if second else "urn:visible:A"
        cursor = None if second else next_id
    elif actor == "shared":
        identifier = "urn:fixture:shared"
    page = {"paging_metadata": {}, "result": []}
    if cursor:
        page["paging_metadata"]["cursor"] = b64(str(cursor).encode())
    if identifier:
        page["result"] = [{"type": "ModelReference", "keys": [{"type": "Submodel", "value": identifier}]}]
    path = PATH + "?limit=1"
    if second:
        path += "&cursor=" + b64(str(next_id).encode())
    return Read("GET", path, None, page)


def trace_reads(args, cluster, axis, issuer, rules, cases, roots, width):
    collect_plans(cluster, axis, True, args.engine)
    with service(args, cluster, axis, issuer, rules, axis + "-trace", False) as port:
        for actor, second in cases:
            read = read_for(actor, roots, width, second, args.engine)
            offset = cluster.log.stat().st_size
            read.verified(port, issuer.token(actor))
            plans = extract_plans(cluster.log, offset)
            protected_calls = (
                p for p in plans if p.get("Session User") == "sm_protected"
                and "read_shell_reference_page" in p.get("Query Text", "")
            )
            if args.engine == "protected" and not any(protected_calls):
                raise RuntimeError("BENCH-SHELLPAGE-TRACE missing protected page call")
            page = "next" if second else "first"
            output = args.output / f"{axis}-{actor}-{page}.json"
            output.write_text(json.dumps(plans, indent=2, default=str))
            counts = rows_examined(plans, RELATIONS)
            if args.engine == "protected" and args.size > 100000:
                ceiling = 0 if actor in ("hidden", "split-hidden") else 32
                if max(counts.values()) > ceiling:
                    raise RuntimeError(f"BENCH-SHELLPAGE-PLAN {output.name}: {counts}")
            yield actor, second, counts


def evidence(args, cluster, axis, issuer, roots, width):
    rules = policy()
    cases = [("whole", False), ("mixed", False), ("restored", False), ("split-hidden", False)]
    if args.engine == "protected":
        prepare_read_companion(args, cluster, axis, issuer, rules, "page-" + axis, False)
        check_grants(cluster, axis, RELATIONS)
        cases.extend([("selected", False), ("selected", True), ("mixed", True), ("hidden", False), ("owner", False), ("shared", False)])
    rows = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        status, _, _, _ = request(port, issuer.token("ungranted"), path=PATH + "?limit=1")
        if status != 403:
            raise RuntimeError("BENCH-SHELLPAGE-DENIAL expected 403")
        for actor, second in cases:
            read = read_for(actor, roots, width, second, args.engine)
            token = issuer.token(actor)
            read.verified(port, token)
            conditional = check_reference_etag(port, token, read)
            encoded = json.dumps(read.want, sort_keys=True, separators=(",", ":")).encode()
            for concurrency in args.concurrency:
                measured = timings(port, token, read, concurrency, args.samples, 2)
                rows.append(dict(axis=axis, roots=roots, target_width=width, actor=actor,
                                 continuation=second, response_sha256=hashlib.sha256(encoded).hexdigest(),
                                 conditional_get=conditional, **measured))
    plans = {(actor, second): counts for actor, second, counts in trace_reads(
        args, cluster, axis, issuer, rules, cases, roots, width
    )}
    for row in rows:
        row["reference_rows_examined"] = plans[row["actor"], row["continuation"]]
    return rows


if __name__ == "__main__":
    run(arguments("shell-page"), __file__, seed, evidence)
