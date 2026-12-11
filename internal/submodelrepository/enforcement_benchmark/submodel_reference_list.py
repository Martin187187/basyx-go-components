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
from types import SimpleNamespace
from functools import partial

from identity import b64
from identifier_benchmark import equals, measure_pages, reference_page
from shell_benchmark import arguments, read_rule, run
from submodel_full_list import root_id, seed as seed_submodels

ROUTE = "/submodels/$reference"
SEMANTIC = "urn:benchmark:page:target"
COMMON_SEMANTIC = "urn:benchmark:page:common"
LATE_SEMANTIC = "urn:benchmark:page:late"
CHILDREN = ("submodel_element", "submodel_element_payload", "property_element")
RELATIONS = (
    "submodel", "submodel_payload", "submodel_semantic_id_reference",
    "submodel_semantic_id_reference_key", "submodel_semantic_id_reference_payload",
    "submodel_supplemental_semantic_id_reference", "submodel_supplemental_semantic_id_reference_key",
    "submodel_supplemental_semantic_id_reference_payload", *CHILDREN,
)


def seed(cluster, axis, size):
    config = SimpleNamespace(layout="flat", profile=[], value="qualified", mixed_leaves=False,point=False)
    roots, width = seed_submodels(config, cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        conn.run(
            """WITH refs AS (INSERT INTO submodel_semantic_id_reference(id,type)
                 SELECT id,0 FROM submodel RETURNING id)
               INSERT INTO submodel_semantic_id_reference_key(reference_id,position,type,value)
                 SELECT r.id,0,11,CASE WHEN s.submodel_identifier=:last THEN CAST(:semantic AS text)
                   ELSE s.submodel_identifier END FROM refs r JOIN submodel s ON s.id=r.id""",
            last=root_id(roots), semantic=SEMANTIC,
        )
        conn.run(
            """WITH ref AS (INSERT INTO submodel_supplemental_semantic_id_reference(submodel_id,position,type)
                 SELECT id,0,0 FROM submodel WHERE submodel_identifier=:previous RETURNING id)
               INSERT INTO submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value)
                 SELECT id,0,11,CAST(:semantic AS text) FROM ref""",
            previous=root_id(roots-1), semantic=SEMANTIC,
        )
        conn.run(
            """WITH refs AS (INSERT INTO submodel_supplemental_semantic_id_reference(submodel_id,position,type)
                 SELECT id,1,0 FROM submodel RETURNING id)
               INSERT INTO submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value)
                 SELECT id,0,11,CAST(:semantic AS text) FROM refs""",
            semantic=COMMON_SEMANTIC,
        )
        conn.run(
            """WITH refs AS (INSERT INTO submodel_supplemental_semantic_id_reference(submodel_id,position,type)
                 SELECT id,2,0 FROM submodel WHERE submodel_identifier>=:first RETURNING id)
               INSERT INTO submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value)
                 SELECT id,0,11,CAST(:semantic AS text) FROM refs""",
            first=root_id(max(1, roots-5)), semantic=LATE_SEMANTIC,
        )
        counts = conn.run(
            """SELECT (SELECT count(*) FROM submodel_semantic_id_reference_key),
                      (SELECT count(*) FROM submodel_supplemental_semantic_id_reference_key)"""
        )[0]
        if list(counts) != [roots, roots + 1 + min(roots,6)]:
            raise RuntimeError(f"BENCH-SMREFPAGE-SEED unexpected reference counts {counts}")
        conn.run("RESET enable_seqscan")
        conn.run("ANALYZE")
    return roots, width


page = partial(reference_page, ROUTE, "Submodel")


def evidence(args, cluster, axis, issuer, roots, width):
    selected = read_rule("selected", ROUTE)
    selected["FORMULA"] = {"$and": [selected["FORMULA"], equals("$sm#id", root_id(roots))]}
    hidden = read_rule("masked", ROUTE)
    hidden["FILTER"] = {"FRAGMENT": "$sm#semanticId", "CONDITION": {"$boolean": False}}
    hidden_supplemental = read_rule("maskedSupplemental", ROUTE)
    hidden_supplemental["FILTER"] = {"FRAGMENT": "$sm#supplementalSemanticIds[]", "CONDITION": {"$boolean": False}}
    rules = {"AllAccessPermissionRules": {"rules": [read_rule("reader", ROUTE), selected, hidden, hidden_supplemental]}}
    def encoded_semantic(value):
        return b64(json.dumps({"type": "ExternalReference", "keys": [{"type": "GlobalReference", "value": value}]}).encode())

    semantic = encoded_semantic(SEMANTIC)
    common_semantic = encoded_semantic(COMMON_SEMANTIC)
    last = root_id(roots)
    previous = root_id(roots-1)
    operations = [
        ("first", "reader", page([root_id(1),root_id(2)],root_id(3))),
        ("last", "reader", page([previous,last],cursor=previous)),
        ("readable-external", "reader", page([last],idShort=f"Model{roots}",cursor=root_id(2))),
        ("semantic", "reader", page([previous,last],semanticId=semantic)),
        ("semantic-masked", "masked", page([previous],semanticId=semantic)),
        ("named", "selected", page([last])),
        ("named-common", "selected", page([last],semanticId=common_semantic)),
        ("idShort-common", "reader", page([last],idShort=f"Model{roots}",semanticId=common_semantic)),
        ("late-semantic", "reader", page([root_id(max(1,roots-5)),root_id(max(1,roots-5)+1)],
            root_id(max(1,roots-5)+2), semanticId=encoded_semantic(LATE_SEMANTIC))),
        ("common-semantic", "reader", page([root_id(1),root_id(2)],root_id(3),semanticId=common_semantic)),
        ("common-continuation", "reader", page([previous,last],cursor=previous,semanticId=common_semantic)),
        ("common-masked", "maskedSupplemental", page([],semanticId=common_semantic)),
    ]
    plan_limits = {}
    if axis == "width":
        # Four roots and at most three references per root fit in single-page tables.
        # PostgreSQL may rescan them for its bounded prefix and final projection.
        bound = (2 * roots * 3 + 1) * (2 * roots + 1)
        plan_limits = {relation: bound for relation in RELATIONS if "semantic_id_reference" in relation}
    return measure_pages(
        args, cluster, axis, issuer, roots, width, operations, rules, ROUTE,
        "read_submodel_references", RELATIONS, CHILDREN, plan_limits=plan_limits,
    )


if __name__ == "__main__":
    opts = arguments("submodel-reference-list", description="Measure Submodel reference pages, typed selectors and child independence.")
    run(opts,__file__,seed,evidence,dependencies=("identifier_benchmark.py","submodel_full_list.py"))
