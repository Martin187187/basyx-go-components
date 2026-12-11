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

from identifier_benchmark import measure_pages
from identity import b64
from run import Read
from shell_benchmark import arguments, read_rule, run
from submodel_full_list import root_id, seed, value_string

CHILD_DATA = (
    "property_element",
    "property_element_payload",
    "submodel_element_payload",
    "submodel_element_semantic_id_reference",
    "submodel_element_semantic_id_reference_key",
)
RELATIONS = ("submodel", "submodel_element", "submodel_payload", *CHILD_DATA)


def route(identifier):
    return "/submodels/" + b64(identifier.encode()) + "/submodel-elements/$reference"


def page(identifier, names, after=None, more=None):
    query = {"limit": 1}
    if after is not None:
        query["cursor"] = b64(after.encode())
    references = [
        {
            "type": "ModelReference",
            "keys": [
                {"type": "Submodel", "value": identifier},
                {"type": "Property", "value": name},
            ],
        }
        for name in names
    ]
    metadata = {"cursor": b64(more.encode())} if more is not None else {}
    return Read("GET", route(identifier) + "?" + urlencode(query), None, {
        "paging_metadata": metadata, "result": references,
    })


def seed_references(args, cluster, axis, size):
    roots, width = seed(args, cluster, axis, size)
    with cluster.connect(axis) as connection:
        connection.run(
            """INSERT INTO resource_revision(kind,identifier,revision)
               VALUES ('submodel',:id,31) ON CONFLICT(kind,identifier) DO NOTHING""",
            id=root_id(roots),
        )
    return roots, width


def cases(cluster, axis, roots, width):
    parent = root_id(1)
    first, second = "P00000001", "P00000002"
    last = f"P{width:08d}"
    with cluster.connect(axis) as connection:
        identifiers = dict(connection.run(
            """SELECT e.idshort_path,e.id FROM submodel_element e
               JOIN submodel s ON s.id=e.submodel_id
               WHERE s.submodel_identifier=:id AND e.idshort_path=ANY(CAST(:paths AS text[]))""",
            id=parent, paths=[first, second],
        ))
    first_cursor = f"{first}|{identifiers[first]}"
    second_cursor = f"{second}|{identifiers[second]}" if width > 2 else None
    following = [second] if width > 1 else []
    operations = []
    for actor in ("visible", "masked"):
        operations.extend((
            ("first-" + actor, actor, page(parent, [first], more=first_cursor if width > 1 else None)),
            ("resume-" + actor, actor, page(parent, following, after=first_cursor, more=second_cursor)),
        ))
    operations.extend((
        ("path-only", "visible", page(parent, following, after=first, more=second_cursor)),
        ("last", "visible", page(parent, [], after=last)),
        ("missing", "visible", page(parent, [], after="Missing")),
        ("last-parent", "visible", page(root_id(roots), [first])),
    ))
    if width > 1:
        operations.append(("last-member", "masked", page(parent, [last], after=f"P{width - 1:08d}")))
    return operations


def measure(args, cluster, axis, issuer, roots, width):
    rules = [read_rule(actor, "/submodels/*") for actor in ("visible", "masked")]
    rules[1]["FILTER"] = {"FRAGMENT": "$sme#value", "CONDITION": {"$boolean": False}}
    rows = measure_pages(
        args, cluster, axis, issuer, roots, width, cases(cluster, axis, roots, width),
        {"AllAccessPermissionRules": {"rules": rules}}, route(root_id(1)),
        "read_element_reference_page", RELATIONS, CHILD_DATA, capture_wire_cache=True,
    )
    if any(not entry["etag"] for entry in rows):
        raise RuntimeError("BENCH-ELEMENTREF-VALIDATOR readable parent is missing its ETag")
    return rows


if __name__ == "__main__":
    opts = arguments(
        "top-element-reference-page",
        description="Measure addressed element-reference pages across parent count and parent width.",
    )
    opts.point = True
    opts.layout = "flat"
    opts.profile = ["visible", "masked"]
    opts.value = value_string(16)
    opts.mixed_leaves = False
    run(opts, __file__, partial(seed_references, opts), measure,
        dependencies=("submodel_full_list.py", "identifier_benchmark.py"))
