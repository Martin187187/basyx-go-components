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

from functools import partial

from identifier_benchmark import equals, identifier_page, measure_pages
from shell_benchmark import arguments, read_rule, run
from submodel_descriptor import IDENTIFIER, RELATIONS, seed

ROUTE = "/query/submodel-descriptors"
page = partial(identifier_page, ROUTE, "$smdesc")


def seed_query(cluster, axis, size):
    roots, width = seed(cluster, axis, size, minimum_roots=4)
    with cluster.connect(axis) as conn:
        conn.run(
            "UPDATE public.submodel_descriptor SET id_short='Target' WHERE id=:id",
            id=IDENTIFIER,
        )
        conn.run(
            "INSERT INTO submodel_descriptor_semantic_id_reference(id,type) SELECT descriptor_id,0 FROM submodel_descriptor"
        )
        conn.run(
            """INSERT INTO submodel_descriptor_semantic_id_reference_key(reference_id,position,type,value)
            SELECT least(n,CAST(:roots AS integer)),greatest(n-CAST(:roots AS integer),0),11,
                   CASE WHEN n=:last THEN 'urn:key:selected' ELSE 'urn:key:common' END
              FROM generate_series(1,CAST(:last AS integer)) n""",
            roots=roots,
            last=roots + width - 1,
        )
        conn.run("ANALYZE public.submodel_descriptor_semantic_id_reference_key")
        counts = conn.run(
            """SELECT (SELECT count(*) FROM submodel_descriptor WHERE aas_descriptor_id IS NULL),
                      (SELECT count(*) FROM aas_descriptor_endpoint WHERE descriptor_id=:owner),
                      (SELECT count(*) FROM submodel_descriptor_semantic_id_reference_key WHERE reference_id=:owner)""",
            owner=roots,
        )[0]
    if list(counts) != [roots, width, width]:
        raise RuntimeError(
            f"BENCH-DESCRIPTORQUERY-FIXTURE unexpected roots and width {counts}"
        )
    return roots, width


def evidence(args, cluster, axis, issuer, roots, width):
    ids = sorted([IDENTIFIER, *(f"urn:other:{i}" for i in range(roots - 3, roots))])
    rules = [read_rule("reader", ROUTE)]
    for actor, fragment in (
        ("masked", "$smdesc#idShort"),
        ("semanticMask", "$smdesc#semanticId"),
        ("childMask", "$smdesc#endpoints[]"),
        ("overlap", "$smdesc#idShort"),
        ("overlap", "$smdesc#semanticId"),
        ("oneVisible", "$smdesc#idShort"),
    ):
        rule = read_rule(actor, ROUTE)
        rule["FILTER"] = {"FRAGMENT": fragment, "CONDITION": {"$boolean": False}}
        rules.append(rule)
    for actor, field, value in (
        ("oneVisible", "$smdesc#id", IDENTIFIER),
        (
            "byEndpoint",
            "$smdesc#endpoints[].protocolinformation.href",
            f"urn:endpoint:{roots + width - 1}",
        ),
        ("byKey", "$smdesc#semanticId.keys[].value", "urn:key:selected"),
    ):
        rule = read_rule(actor, ROUTE)
        rule["FORMULA"] = {"$and": [rule["FORMULA"], equals(field, value)]}
        rules.append(rule)
    cases = [
        ("first", "reader", page(ids, ids[:2], next_cursor=ids[2])),
        ("next", "reader", page(ids, ids[2:], cursor=ids[2])),
        ("external", "reader", page(ids[3:], ids[3:], cursor=ids[1])),
        ("idShort", "reader", page(ids, [IDENTIFIER], name="Target")),
        ("masked-identifier", "masked", page(ids, [])),
        ("masked-idShort", "masked", page(ids, [], name="Target")),
        ("masked-semantic", "semanticMask", page(ids, [])),
        ("masked-child", "childMask", page(ids, ids[:2], next_cursor=ids[2])),
        ("overlapping-masks", "overlap", page(ids, ids[:2], next_cursor=ids[2])),
        ("one-visible", "oneVisible", page(ids, [IDENTIFIER])),
        ("href-formula", "byEndpoint", page(ids, [IDENTIFIER])),
        ("semantic-formula", "byKey", page(ids, [IDENTIFIER])),
    ]
    return measure_pages(
        args,
        cluster,
        axis,
        issuer,
        roots,
        width,
        cases,
        {"AllAccessPermissionRules": {"rules": rules}},
        ROUTE,
        "query_submodel_descriptor_ids",
        RELATIONS,
        ("descriptor_payload",),
    )


if __name__ == "__main__":
    args = arguments(
        "descriptor-identifier-page",
        description="Measure finite global Submodel Descriptor queries on a disposable database.",
    )
    run(
        args,
        __file__,
        seed_query,
        evidence,
        dependencies=("identifier_benchmark.py", "submodel_descriptor.py"),
    )
