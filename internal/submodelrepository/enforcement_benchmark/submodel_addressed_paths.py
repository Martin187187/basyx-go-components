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
from urllib.parse import urlencode

from identity import b64
from identifier_benchmark import measure_pages
from run import Read
from shell_benchmark import arguments, read_rule, run
from submodel_full_list import root_id
from submodel_path_list import CHILD_PAYLOADS, RELATIONS, seed

ROOT_SUFFIX = "/$path"
PAGE_SUFFIX = "/submodel-elements/$path"


def target(root, suffix, **query):
    route = "/submodels/" + b64(root.encode()) + suffix
    return route if not query else route + "?" + urlencode(query)


def paths(root, suffix, expected, **params):
    return Read("GET", target(root, suffix, **params), None, expected)


def page(root, expected, next_position=None, **params):
    metadata = {} if next_position is None else {"cursor": b64(next_position.encode())}
    return paths(root, PAGE_SUFFIX, {"result": expected, "paging_metadata": metadata}, **params)


def evidence(args, cluster, axis, issuer, roots, width):
    root = root_id(1)
    names = ["Group"] + [f"Group.P{i:08d}" for i in range(1, width + 1)]
    with cluster.connect(axis) as conn:
        group_id = conn.run(
            """SELECT e.id FROM submodel_element e JOIN submodel s ON s.id=e.submodel_id
               WHERE s.submodel_identifier=:id AND e.idshort_path='Group'""",
            id=root,
        )[0][0]
    visible = read_rule("reader", "/submodels/*")
    masked = read_rule("masked", "/submodels/*")
    masked["FILTER"] = {"FRAGMENT": "$sme.Group#value", "CONDITION": {"$boolean": False}}
    policy = {"AllAccessPermissionRules": {"rules": [visible, masked]}}
    approved = ["Group"] if args.engine == "protected" else names

    def measure(suffix, function, operations, limits=None):
        return measure_pages(
            args, cluster, axis, issuer, roots, width, operations, policy, target(root, suffix),
            function, RELATIONS, CHILD_PAYLOADS, plan_limits=limits, capture_wire_cache=True,
        )

    full_limit = {"submodel_element": max(32, len(names) * 3)}
    root_function = "read_submodel_root_paths"
    complete = measure(
        ROOT_SUFFIX, root_function, [("all-paths", "reader", paths(root, ROOT_SUFFIX, names))], full_limit,
    )
    if args.only_complete:
        return complete

    root_cases = [
        ("core", "reader", paths(root, ROOT_SUFFIX, ["Group"], level="core")),
        ("hidden", "masked", paths(root, ROOT_SUFFIX, approved)),
        ("last-root", "reader", paths(root_id(roots), ROOT_SUFFIX, ["P00000001"])),
    ]
    root_rows = measure(ROOT_SUFFIX, root_function, root_cases, full_limit if args.engine == "legacy" else None)
    next_position = f"Group|{group_id}"
    paged_cases = [
        ("first-page", "reader", page(root, ["Group"], next_position, limit=1)),
        ("hidden-first", "masked", page(root, ["Group"], next_position if len(approved) > 1 else None, limit=1)),
        ("missing-position", "reader", page(root, [], limit=1, cursor=b64(b"Missing"))),
        ("core-page", "reader", page(root, ["Group"], limit=1, level="core")),
        ("last-position", "reader", page(root, [], limit=1, cursor=b64(names[-1].encode()))),
    ]
    pages = measure(PAGE_SUFFIX, "read_element_path_page", paged_cases)
    return [*complete, *root_rows, *pages]


def options(parser):
    parser.add_argument("--only-complete", action="store_true", help="Measure the full unpaged visible response.")


if __name__ == "__main__":
    opts = arguments(
        "submodel-addressed-paths",
        description="Measure complete and paged addressed Submodel path arrays.",
        configure=options,
    )
    opts.sparse = False
    run(
        opts, __file__, partial(seed, opts), evidence,
        dependencies=("submodel_path_list.py", "identifier_benchmark.py", "submodel_full_list.py"),
    )
