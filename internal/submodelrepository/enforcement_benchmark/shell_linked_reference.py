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

import gzip
import json
from functools import partial

from identity import b64
from identifier_benchmark import measure_pages
from run import Read, collect_plans, extract_plans, prepare_read_companion, request, service
from shell_benchmark import TARGET, arguments, read_rule, rows_examined, run, seed_shells

LINKED = "urn:benchmark:linked-submodel"
PEER_ONLY = "urn:benchmark:peer-target"
RELATIONS = (
    "aas", "aas_payload", "aas_submodel_reference", "aas_submodel_reference_key",
    "aas_submodel_reference_payload", "submodel", "submodel_payload", "submodel_element",
)


def route(shell, submodel, representation):
    return "/shells/" + b64(shell.encode()) + "/submodels/" + b64(submodel.encode()) + "/$" + representation


def reference(identifier):
    return {"type": "ModelReference", "keys": [{"type": "Submodel", "value": identifier}]}


def seed_links(mixed, cluster, axis, size):
    roots = size if axis == "roots" or mixed else 4
    width = size if axis == "width" else 1
    total = roots + width - 1
    with cluster.connect(axis) as conn:
        seed_shells(conn, roots)
        conn.run(
            """WITH s AS (INSERT INTO submodel(submodel_identifier,id_short)
                 VALUES (:linked,'Linked'),(:peer,'Peer') RETURNING id)
               INSERT INTO submodel_payload(submodel_id) SELECT id FROM s""",
            linked=LINKED, peer=PEER_ONLY,
        )
        conn.run(
            """INSERT INTO resource_revision(kind,identifier,revision)
               VALUES ('submodel',:linked,101),('submodel',:peer,103)""", linked=LINKED, peer=PEER_ONLY,
        )
        # Owner 1 links only the peer target. The remaining peers all share the addressed target.
        # The target Shell holds its one matching key at its last physical position.
        for start in range(1, total + 1, 8000):
            end = min(start + 7999, total)
            conn.run(
                """INSERT INTO aas_submodel_reference(id,aas_id,position,type)
                   SELECT i,least(i,:roots),greatest(i-CAST(:roots AS integer),0),1
                   FROM generate_series(CAST(:start AS integer),CAST(:end AS integer)) i""",
                roots=roots, start=start, end=end,
            )
            conn.run(
                """INSERT INTO aas_submodel_reference_key(reference_id,position,type,value)
                   SELECT i,0,20,CASE WHEN i=1 THEN CAST(:peer AS text) WHEN i<:roots OR i=:last THEN CAST(:target AS text)
                    ELSE 'urn:benchmark:other-member:'||i END
                   FROM generate_series(CAST(:start AS integer),CAST(:end AS integer)) i""",
                peer=PEER_ONLY, target=LINKED, roots=roots, last=total, start=start, end=end,
            )
        conn.run("ANALYZE")
        counts = conn.run(
            """SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM aas_submodel_reference),
              (SELECT count(*) FROM aas_submodel_reference WHERE aas_id=:roots),
              (SELECT count(*) FROM aas_submodel_reference_key WHERE value=:target)""", roots=roots, target=LINKED,
        )[0]
        if list(counts) != [roots, total, width, roots - 1]:
            raise RuntimeError(f"BENCH-LINKED-SEED unexpected counts {counts}")
    return roots, width


def check_other_owner(args, cluster, axis, issuer, rules):
    label = axis + "-unlinked"
    collect_plans(cluster, axis, True, args.engine)
    try:
        with service(args, cluster, axis, issuer, rules, label, False) as port:
            token = issuer.token("all")
            offset = cluster.log.stat().st_size
            status, body, _, etag = request(port, token, "GET", route("urn:benchmark:other:1", LINKED,args.representation), headers={"If-None-Match": "*"})
            if status != 404 or etag or b"AASREPO-CHECKSMREFINAAS-SMREFNOTFOUND" not in body:
                raise RuntimeError(f"BENCH-LINKED-OWNER {status} {body[:250]!r}")
            plans = extract_plans(cluster.log, offset)
            with gzip.open(args.output / (label + ".json.gz"), "wt") as output:
                json.dump(plans, output, default=str)
            counts = rows_examined(plans, RELATIONS)
            if args.engine == "protected":
                fixed = any(p.get("Session User") == "sm_protected" and args.projection_function in p.get("Query Text", "") for p in plans)
                if not fixed or counts["submodel_element"] or max(counts.values()) > 32:
                    raise RuntimeError(f"BENCH-LINKED-OWNER-PLAN unauthorized or unbounded lookup {counts}")
            return {"case": "unlinked-owner", "axis": axis, "status": status, "etag": etag, "catalog_rows_examined": counts}
    finally:
        collect_plans(cluster, axis, False, args.engine)


def evidence(args, cluster, axis, issuer, roots, width):
    path = route(TARGET, LINKED,args.representation)
    parent = "/shells/" + b64(TARGET.encode())
    masked_parent = read_rule("masked", parent)
    masked_parent["FILTER"] = {"FRAGMENT": "$aas#submodels[]", "CONDITION": {"$boolean": False}}
    rules = [read_rule("all", "/shells/*"), masked_parent, read_rule("masked", path)]
    body = reference(LINKED) if args.representation == "reference" else {"modelType":"Submodel","id":LINKED,"idShort":"Linked"}
    op=Read("GET",path,None,body)
    cases=[("visible","all",op),("masked-parent-link","masked",op)]
    if args.representation == "metadata":
        mask = read_rule("target-mask",path)
        mask["FILTER"]={"FRAGMENT":"$sm#idShort","CONDITION":{"$boolean":False}}
        rules.extend([read_rule("target-mask",parent),mask])
        cases.append(("masked-target","target-mask",Read("GET",path,None,{"modelType":"Submodel","id":LINKED})))
    rules={"AllAccessPermissionRules":{"rules":rules}}
    result = measure_pages(
        args, cluster, axis, issuer, roots, width, cases,
        rules, path, args.projection_function, RELATIONS, ("submodel_element",),
        capture_wire_cache=True,
    )
    if args.engine == "protected":
        prepare_read_companion(args, cluster, axis, issuer, rules, "negative-" + axis, False)
    result.append(check_other_owner(args, cluster, axis, issuer, rules))
    return result


def options(parser):
    parser.add_argument("--mixed", action="store_true", help="Combine a wide owner with the same target on many unrelated Shells.")
    parser.add_argument("--service",choices=("aasrepositoryservice","aasenvironmentservice"),default="aasenvironmentservice")
    parser.add_argument("--representation",choices=("reference","metadata"),default="reference")
    parser.add_argument("--projection-function", help="Fixed SQL function used by the guarded route.")


if __name__ == "__main__":
    opts = arguments("shell-linked-reference", description="Verify scoped AAS / Submodel linked reference point lookup.", configure=options)
    opts.policy_scope = "submodelrepositoryservice"
    opts.service_executable=opts.service
    opts.projection_function=opts.projection_function or "read_linked_submodel_"+opts.representation
    run(opts, __file__, partial(seed_links, opts.mixed), evidence, dependencies=("identifier_benchmark.py",))
