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

import json
from functools import partial

from identity import b64
from identifier_benchmark import measure_pages
from run import Read, request, service
from shell_benchmark import TARGET, arguments, read_rule, run
from shell_linked_reference import LINKED, PEER_ONLY, RELATIONS, route, seed_links


def seed_paths(mixed, members, cluster, axis, size):
    roots, width = seed_links(mixed, cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """WITH c AS (INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,depth)
                  SELECT id,'Group','Group',10,0 FROM submodel WHERE submodel_identifier=:model RETURNING id,submodel_id),
               collection AS (INSERT INTO submodel_element_collection(id) SELECT id FROM c),
               p AS (INSERT INTO submodel_element(submodel_id,parent_sme_id,root_sme_id,id_short,idshort_path,model_type,position,depth)
                  SELECT c.submodel_id,c.id,c.id,'Child'||i,'Group.Child'||i,11,i,1
                    FROM c CROSS JOIN generate_series(1,CAST(:members AS integer)) i RETURNING id)
               INSERT INTO property_element(id,value_type,value_text) SELECT id,24,'private value' FROM p""",
            members=members,
            model=LINKED,
        )
        conn.run(
            """WITH l AS (INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,depth)
                  SELECT id,'Seq','Seq',9,0 FROM submodel WHERE submodel_identifier=:model RETURNING id,submodel_id),
               meta AS (INSERT INTO submodel_element_list(id,order_relevant,type_value_list_element,value_type_list_element)
                  SELECT id,true,10,24 FROM l),
               p AS (INSERT INTO submodel_element(submodel_id,parent_sme_id,root_sme_id,idshort_path,model_type,position,depth)
                  SELECT l.submodel_id,l.id,l.id,'Seq['||i||']',11,i,1 FROM l CROSS JOIN generate_series(0,1) i RETURNING id)
               INSERT INTO property_element(id,value_type,value_text) SELECT id,24,'visible list member' FROM p""",
            model=LINKED,
        )
        conn.run("ANALYZE")
    return roots, width


def masked(actor, path, field):
    rule = read_rule(actor, path)
    rule["FILTER"] = {"FRAGMENT": field, "CONDITION": {"$boolean": False}}
    return rule


def closed_rule(path):
    rule = read_rule("closed", path)
    rule["FILTERLIST"] = [
        {"FRAGMENT": field, "CONDITION": {"$boolean": False}}
        for field in ("$sme.Group#value", "$sme.Seq#value")
    ]
    return rule


def direct_controls(args, port, issuer, direct, all_paths):
    if args.service != "aasenvironmentservice":
        return []
    expected = ["Group", "Seq"] if args.engine == "protected" else all_paths
    token = issuer.token("closed")
    records = []
    for label, uri, want in (
        ("direct-closed", direct + "/$path", expected),
        (
            "direct-collection-child",
            direct + "/submodel-elements/Group.Child1",
            {
                "modelType": "Property",
                "idShort": "Child1",
                "valueType": "xs:string",
                "value": "private value",
            },
        ),
        (
            "direct-list-member",
            direct + "/submodel-elements/Seq[0]",
            {
                "modelType": "Property",
                "valueType": "xs:string",
                "value": "visible list member",
            },
        ),
    ):
        status, body, _, tag = request(port, token, "GET", uri)
        if status != 200 or not tag or json.loads(body) != want:
            raise RuntimeError(
                f"BENCH-LINKEDPATHS-DIRECT {label} {status} {body[:300]!r}"
            )
        records.append(
            {"case": label, "status": status, "etag": tag, "body": json.loads(body)}
        )
    return records


def controls(args, cluster, axis, issuer, rules, path, direct, deep):
    with service(args, cluster, axis, issuer, rules, axis + "-controls", False) as port:
        rows = []
        for label, actor, uri, condition in (
            ("excluded", "excluded", path, ""),
            ("excluded-revalidate", "excluded", path, "*"),
            ("unlinked", "all", route("urn:benchmark:other:1", LINKED, "path"), "*"),
            ("empty", "all", route("urn:benchmark:other:1", PEER_ONLY, "path"), ""),
            (
                "empty-revalidate",
                "all",
                route("urn:benchmark:other:1", PEER_ONLY, "path"),
                "*",
            ),
            ("bad-level", "all", path + "?level=invalid", ""),
        ):
            status, body, _, tag = request(
                port,
                issuer.token(actor),
                "GET",
                uri,
                headers={"If-None-Match": condition} if condition else {},
            )
            row = {
                "case": label,
                "axis": axis,
                "status": status,
                "etag": tag,
                "body": body.decode(),
            }
            expected = {
                "excluded": 404 if args.engine == "protected" else 200,
                "excluded-revalidate": 404 if args.engine == "protected" else 304,
                "unlinked": 404,
                "empty": 200,
                "empty-revalidate": 304,
                "bad-level": 400,
            }[label]
            if (
                status != expected
                or (status >= 400 and tag)
                or (status == 200 and (not tag or body.strip() != b"[]"))
                or (status == 304 and (not tag or body))
            ):
                raise RuntimeError(f"BENCH-LINKEDPATHS-CONTROL {row}")
            rows.append(row)
        return rows + direct_controls(args, port, issuer, direct, deep)


def evidence(args, cluster, axis, issuer, roots, width):
    parent = "/shells/" + b64(TARGET.encode())
    path = route(TARGET, LINKED, "path")
    direct = "/submodels/" + b64(LINKED.encode())
    excluded = read_rule("excluded", path)
    excluded["FORMULA"] = {
        "$and": [
            excluded["FORMULA"],
            {"$eq": [{"$field": "$sm#idShort"}, {"$strVal": "absent"}]},
        ]
    }
    rules = {
        "AllAccessPermissionRules": {
            "rules": [
                read_rule("all", "/shells/*"),
                masked("parent", parent, "$aas#submodels[]"),
                read_rule("parent", path),
                read_rule("closed", parent),
                closed_rule(path),
                closed_rule(direct + "/$path"),
                read_rule("closed", direct + "/submodel-elements/Group.Child1"),
                read_rule("closed", direct + "/submodel-elements/Seq[0]"),
                read_rule("excluded", parent),
                excluded,
            ]
        }
    }
    deep = [
        "Group",
        *sorted("Group.Child" + str(i) for i in range(1, args.members + 1)),
        "Seq",
        "Seq[0]",
        "Seq[1]",
    ]
    roots_only = ["Group", "Seq"]
    cases = [
        ("deep", "all", Read("GET", path, None, deep)),
        ("core", "all", Read("GET", path + "?level=core", None, roots_only)),
        (
            "closed",
            "closed",
            Read("GET", path, None, roots_only if args.engine == "protected" else deep),
        ),
        ("masked-parent", "parent", Read("GET", path, None, deep)),
    ]
    rows = measure_pages(
        args,
        cluster,
        axis,
        issuer,
        roots,
        width,
        cases,
        rules,
        path,
        "read_submodel_root_paths",
        (*RELATIONS, "property_element"),
        ("property_element",),
        plan_limits={"submodel_element": max(64, 6 * (args.members + 1))},
        capture_wire_cache=True,
    )
    return rows + controls(args, cluster, axis, issuer, rules, path, direct, deep)


def options(parser):
    parser.add_argument("--mixed", action="store_true")
    parser.add_argument("--members", type=int, default=3)
    parser.add_argument(
        "--service",
        choices=("aasrepositoryservice", "aasenvironmentservice"),
        default="aasenvironmentservice",
    )


if __name__ == "__main__":
    opts = arguments(
        "shell-linked-paths",
        description="Verify signed Shell-linked Submodel path projection.",
        configure=options,
    )
    if opts.members < 1:
        raise SystemExit("--members must be at least one")
    opts.policy_scope = "submodelrepositoryservice"
    opts.service_executable = opts.service
    run(
        opts,
        __file__,
        partial(seed_paths, opts.mixed, opts.members),
        evidence,
        dependencies=("identifier_benchmark.py", "shell_linked_reference.py"),
    )
