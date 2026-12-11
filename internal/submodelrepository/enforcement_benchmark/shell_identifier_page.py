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
from shell_benchmark import TARGET, arguments, read_rule, run, seed_shells

ROUTE = "/query/shells"
page = partial(identifier_page, ROUTE, "$aas")
RELATIONS = ("aas", "aas_payload", "asset_information", "specific_asset_id")


def seed(cluster, axis, size):
    roots = size if axis == "roots" else 4
    width = size if axis == "width" else 4
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        seed_shells(conn, roots)
        for start in range(1, width + 1, 4000):
            conn.run(
                """INSERT INTO specific_asset_id(id,asset_information_id,position,name,value)
                   SELECT n,:owner,n-1,'serial','S'||n FROM generate_series(CAST(:lo AS integer),CAST(:hi AS integer)) n""",
                owner=roots, lo=start, hi=min(start + 3999, width),
            )
        conn.run("RESET enable_seqscan")
        for table in RELATIONS:
            conn.run("ANALYZE " + table)
        counts = conn.run("SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM specific_asset_id WHERE asset_information_id=:id)", id=roots)[0]
        if list(counts) != [roots, width]:
            raise RuntimeError(f"BENCH-SHELLQUERY-FIXTURE unexpected counts {counts}")
    return roots, width


def policy(roots):
    rule = read_rule("selected", ROUTE)
    rule["FORMULA"] = {"$and": [rule["FORMULA"], equals("$aas#assetInformation.globalAssetId", f"urn:benchmark:asset:{roots}")]}
    return {"AllAccessPermissionRules": {"rules": [read_rule("reader", ROUTE), rule]}}


def cases(roots):
    ids = sorted([f"urn:benchmark:other:{i}" for i in range(roots - 3, roots)] + [TARGET])
    return [
        ("first", "reader", page(ids, ids[:2], next_cursor=ids[2])),
        ("next", "reader", page(ids, ids[2:], cursor=ids[2])),
        ("external", "reader", page([ids[1], ids[3]], [ids[3]], cursor=ids[2])),
        ("idShort", "reader", page(ids, [TARGET], name=f"Shell{roots}")),
        ("row-formula", "selected", page(ids, [TARGET])),
    ]


def evidence(args, cluster, axis, issuer, roots, width):
    return measure_pages(
        args, cluster, axis, issuer, roots, width, cases(roots), policy(roots),
        ROUTE, "query_shell_ids", RELATIONS, ("aas_payload", "specific_asset_id")
    )


if __name__ == "__main__":
    run(arguments("shell-identifier-page"), __file__, seed, evidence, dependencies=("identifier_benchmark.py",))
