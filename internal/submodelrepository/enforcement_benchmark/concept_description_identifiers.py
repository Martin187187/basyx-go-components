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

ROUTE = "/query/concept-descriptions"
TARGET = "urn:concept:target"
page = partial(identifier_page, ROUTE, "$cd")


def seed(cluster, axis, size):
    roots, width = (size, 1) if axis == "roots" else (4, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """INSERT INTO concept_description(id,id_short,data)
            SELECT id,name,jsonb_build_object('modelType','ConceptDescription','id',id,'idShort',name)
            FROM (SELECT CASE WHEN n=:roots THEN CAST(:target AS text) ELSE 'urn:other:'||n END AS id,
              CASE WHEN n=:roots THEN 'Target' ELSE 'Other' END AS name
              FROM generate_series(1,CAST(:roots AS integer)) n) items""",
            roots=roots,
            target=TARGET,
        )
        conn.run(
            """UPDATE concept_description SET data=data||jsonb_build_object('isCaseOf',refs)
          FROM (SELECT jsonb_agg(jsonb_build_object('type','ExternalReference','keys',
            jsonb_build_array(jsonb_build_object('type','GlobalReference','value','urn:related:'||n))) ORDER BY n) refs
            FROM generate_series(1,CAST(:width AS integer)) n) wide WHERE id=:target""",
            width=width,
            target=TARGET,
        )
        counts = conn.run(
            """SELECT (SELECT count(*) FROM concept_description),
            jsonb_array_length(data->'isCaseOf') FROM concept_description WHERE id=:target""",
            target=TARGET,
        )[0]
        if list(counts) != [roots, width]:
            raise RuntimeError(
                f"BENCH-CDQUERY-FIXTURE unexpected roots and reference width {counts}"
            )
        conn.run("ANALYZE public.concept_description")
    return roots, width


def toast_blocks(cluster, axis):
    with cluster.connect(axis) as conn:
        return conn.run("""SELECT coalesce(toast_blks_hit,0)+coalesce(toast_blks_read,0)
          FROM pg_statio_user_tables WHERE schemaname='public' AND relname='concept_description'""")[
            0
        ][0]


def evidence(args, cluster, axis, issuer, roots, width):
    ids = sorted([TARGET, *(f"urn:other:{i}" for i in range(roots - 3, roots))])
    picked = read_rule("selected", ROUTE)
    picked["FORMULA"] = {"$and": [picked["FORMULA"], equals("$cd#idShort", "Target")]}
    masked = read_rule("masked", ROUTE)
    masked["FILTER"] = {"FRAGMENT": "$cd#idShort", "CONDITION": {"$boolean": False}}
    rules = {
        "AllAccessPermissionRules": {
            "rules": [read_rule("reader", ROUTE), picked, masked]
        }
    }
    cases = [
        ("first", "reader", page(ids, ids[:2], next_cursor=ids[2])),
        ("next", "reader", page(ids, ids[2:], cursor=ids[2])),
        ("external", "reader", page(ids[3:], ids[3:], cursor=ids[1])),
        ("idShort", "reader", page(ids, [TARGET], name="Target")),
        ("row-formula", "selected", page(ids, [TARGET])),
        ("masked-identifier", "masked", page(ids, ids[:2], next_cursor=ids[2])),
        ("masked-idShort", "masked", page(ids, [], name="Target")),
    ]
    before = toast_blocks(cluster, axis)
    rows = measure_pages(
        args,
        cluster,
        axis,
        issuer,
        roots,
        width,
        cases,
        rules,
        ROUTE,
        "query_concept_description_ids",
        ("concept_description",),
        (),
    )
    blocks = toast_blocks(cluster, axis) - before
    if args.engine == "protected" and blocks:
        raise RuntimeError(
            f"BENCH-CDQUERY-TOAST read {blocks} business payload blocks on an identifier page"
        )
    for row in rows:
        row["toast_blocks_for_all_pages"] = blocks
    return rows


if __name__ == "__main__":
    args = arguments(
        "concept-identifier-page",
        description="Measure bounded Concept Description ID queries with unrelated roots and large stored references.",
    )
    run(args, __file__, seed, evidence, dependencies=("identifier_benchmark.py",))
