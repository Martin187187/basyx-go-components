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
import hashlib
import json

from identity import b64
from run import (
    Read,
    check_read_validator,
    collect_plans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    timings,
)
from shell_benchmark import arguments, check_grants, read_rule, rows_examined, run

IDENTIFIER = "urn:benchmark:descriptor"
PATH = "/submodel-descriptors/" + b64(IDENTIFIER.encode())
PROFILES = ("visible", "hidden", "conditional")
ENDPOINTS = "aas_descriptor_endpoint"
RELATIONS = (
    "descriptor",
    "descriptor_payload",
    "submodel_descriptor",
    ENDPOINTS,
    "submodel_descriptor_semantic_id_reference",
    "submodel_descriptor_semantic_id_reference_key",
)


def seed(cluster, axis, size, minimum_roots=1):
    roots, width = (size, 1) if axis == "roots" else (minimum_roots, size)
    with cluster.connect(axis) as conn:
        conn.run(
            "INSERT INTO descriptor(id) SELECT generate_series(1,CAST(:roots AS integer))",
            roots=roots,
        )
        conn.run(
            """INSERT INTO submodel_descriptor(descriptor_id,position,id_short,id)
          SELECT id,0,'Fixture',CASE WHEN id=:roots THEN CAST(:name AS text) ELSE 'urn:other:'||id END FROM descriptor""",
            roots=roots,
            name=IDENTIFIER,
        )
        conn.run(
            "INSERT INTO descriptor_payload(descriptor_id,description_payload,displayname_payload,administrative_information_payload) SELECT id,'[]','[]','{}' FROM descriptor"
        )
        conn.run(
            """INSERT INTO aas_descriptor_endpoint(descriptor_id,position,interface,href)
          SELECT least(n,CAST(:roots AS integer)),greatest(n-CAST(:roots AS integer),0),'SUBMODEL-3.0', 'urn:endpoint:'||n
          FROM generate_series(CAST(:total AS integer),1,-1) n""",
            roots=roots,
            total=roots + width - 1,
        )
        conn.run(
            "INSERT INTO resource_revision(kind,identifier,revision) VALUES('submodelDescriptor',:id,1)",
            id=IDENTIFIER,
        )
        conn.run("ANALYZE")
    return roots, width


def rules_for(last):
    rules = [read_rule(actor, PATH) for actor in PROFILES]
    for rule in rules[1:]:
        rule["FILTER"] = {
            "FRAGMENT": "$smdesc#endpoints[]",
            "CONDITION": {"$boolean": False},
        }
    rules[2]["FORMULA"] = {
        "$and": [
            rules[2]["FORMULA"],
            {
                "$eq": [
                    {"$field": "$smdesc#endpoints[].protocolinformation.href"},
                    {"$strVal": "urn:endpoint:" + str(last)},
                ]
            },
        ]
    }
    return {"AllAccessPermissionRules": {"rules": rules}}


def expected(actor, roots, width):
    body = {"id": IDENTIFIER, "idShort": "Fixture"}
    if actor == "visible":
        body["endpoints"] = [
            {
                "interface": "SUBMODEL-3.0",
                "protocolInformation": {"href": f"urn:endpoint:{n}"},
            }
            for n in range(roots, roots + width)
        ]
    return Read("GET", PATH, None, body)


def trace(args, cluster, axis, issuer, rules, roots, width):
    collect_plans(cluster, axis, True, args.engine)
    output = {}
    for actor in args.profile:
        full_trace = args.engine == "protected" and (width <= 128 or actor != "visible")
        if args.engine == "protected":
            with cluster.connect(axis) as conn:
                setting = "on" if full_trace else "off"
                conn.run(
                    f"ALTER DATABASE {axis} SET auto_explain.log_nested_statements TO '{setting}'"
                )
        with service(
            args, cluster, axis, issuer, rules, axis + "-plans-" + actor, False
        ) as port:
            offset = cluster.log.stat().st_size
            expected(actor, roots, width).verified(port, issuer.token(actor))
            plans = extract_plans(cluster.log, offset)
            with gzip.open(
                args.output / (axis + "-" + actor + "-plans.json.gz"), "wt"
            ) as log:
                json.dump(plans, log)
            if args.engine == "protected" and not any(
                p["Session User"] == "sm_protected"
                and "read_submodel_descriptor" in p["Query Text"]
                for p in plans
            ):
                raise RuntimeError(
                    "BENCH-DESCRIPTOR-TRACE missing scoped descriptor read"
                )
            scans = rows_examined(plans, RELATIONS)
            if full_trace and max(scans.values()) > 128:
                raise RuntimeError(
                    f"BENCH-DESCRIPTOR-BOUNDS unexpected unaddressed scans {scans}"
                )
            output[actor] = scans if full_trace or args.engine != "protected" else None
    return output


def evidence(args, cluster, axis, issuer, roots, width):
    rules = rules_for(roots + width - 1)
    if args.engine == "protected":
        prepare_read_companion(
            args, cluster, axis, issuer, rules, "descriptor-" + axis, False
        )
        check_grants(cluster, axis, RELATIONS)
    rows = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        if request(port, issuer.token("outsider"), path=PATH)[0] != 403:
            raise RuntimeError("BENCH-DESCRIPTOR-DENIAL expected 403")
        for actor in args.profile:
            read = expected(actor, roots, width)
            token = issuer.token(actor)
            read.verified(port, token)
            golden = json.dumps(
                read.want, sort_keys=True, separators=(",", ":")
            ).encode()
            conditional = check_read_validator(port, token, read, len(golden))
            for clients in args.concurrency:
                metrics = timings(port, token, read, clients, args.samples, 1)
                rows.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        target_width=width,
                        actor=actor,
                        conditional_get=conditional,
                        response_sha256=hashlib.sha256(golden).hexdigest(),
                        response_bytes=len(golden),
                        **metrics,
                    )
                )
    plans = trace(args, cluster, axis, issuer, rules, roots, width)
    for row in rows:
        row["examined"] = plans[row["actor"]]
    return rows


if __name__ == "__main__":
    args = arguments(
        "descriptor",
        PROFILES,
        "Measure global Submodel Descriptor point reads with independent directory size and endpoint counts.",
    )
    run(args, __file__, seed, evidence)
