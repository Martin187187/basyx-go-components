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
from shell_linked_paths import closed_rule, masked, options, seed_paths
from shell_linked_reference import LINKED, PEER_ONLY, RELATIONS, route


def seed(mixed, members, cluster, axis, size):
    roots, width = seed_paths(mixed, members, cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """WITH e AS (INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,depth)
            SELECT id,'Bytes','Bytes',15,0 FROM submodel WHERE submodel_identifier=:model RETURNING id)
            INSERT INTO blob_element(id,content_type,value) SELECT id,'text/plain',convert_to('c2FtcGxl','UTF8') FROM e""",
            model=LINKED,
        )
        conn.run("ANALYZE")
    return roots, width


def stage_controls(args, cluster, axis, issuer, rules, path):
    expected = [
        (
            "unlinked",
            "all",
            route("urn:benchmark:other:1", LINKED, "value") + "?level=invalid",
            404,
        ),
        ("missing-shell", "all", route("urn:benchmark:absent", LINKED, "value"), 404),
        ("hidden-target", "excluded", path, 404),
        ("bad-level", "all", path + "?level=invalid&extent=invalid", 400),
        ("bad-extent", "all", path + "?extent=invalid", 400),
        ("empty", "all", route("urn:benchmark:other:1", PEER_ONLY, "value"), 200),
    ]
    rows = []
    with service(args, cluster, axis, issuer, rules, axis + "-controls", False) as port:
        for label, actor, uri, status in expected:
            for tag in ("", "*"):
                got, raw, _, etag = request(
                    port,
                    issuer.token(actor),
                    "GET",
                    uri,
                    headers={"If-None-Match": tag} if tag else {},
                )
                want = 304 if tag and status == 200 else status
                if (
                    got != want
                    or (got >= 400 and etag)
                    or (got == 200 and (not etag or json.loads(raw) != {}))
                    or (got == 304 and (not etag or raw))
                ):
                    raise RuntimeError(
                        f"BENCH-LINKEDVALUE-CONTROL {label} {got} {etag} {raw[:280]!r}"
                    )
                rows.append(
                    dict(
                        case=label,
                        condition=tag,
                        status=got,
                        etag=etag,
                        body=raw.decode(),
                    )
                )
    return rows


def evidence(args, cluster, axis, issuer, roots, width):
    parent = "/shells/" + b64(TARGET.encode())
    path = route(TARGET, LINKED, "value")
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
                read_rule("excluded", parent),
                excluded,
            ]
        }
    }
    blob = {"contentType": "text/plain"}
    deep = {
        "Bytes": blob,
        "Group": {
            "Child" + str(i): "private value" for i in range(1, args.members + 1)
        },
        "Seq": ["visible list member"] * 2,
    }
    with_bytes = {**deep, "Bytes": {**blob, "value": "c2FtcGxl"}}
    cases = [
        ("deep", "all", Read("GET", path, None, deep)),
        (
            "core",
            "all",
            Read(
                "GET",
                path + "?level=core",
                None,
                {"Bytes": blob, "Group": {}, "Seq": []},
            ),
        ),
        (
            "with-blob",
            "all",
            Read("GET", path + "?extent=withBlobValue", None, with_bytes),
        ),
        ("closed", "closed", Read("GET", path, None, {"Bytes": blob})),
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
        "read_submodel_value_page",
        (*RELATIONS, "property_element", "blob_element", "submodel_element_list"),
        (),
        plan_limits={
            "submodel_element": max(120, 12 * (args.members + 5)),
            "property_element": max(64, 5 * (args.members + 2)),
        },
        capture_wire_cache=True,
    )
    return rows + stage_controls(args, cluster, axis, issuer, rules, path)


if __name__ == "__main__":
    opts = arguments(
        "shell-linked-value",
        description="Verify signed Shell-linked Submodel value projection.",
        configure=options,
    )
    if opts.members < 1:
        raise SystemExit("--members must be at least one")
    opts.policy_scope = "submodelrepositoryservice"
    opts.service_executable = opts.service
    run(
        opts,
        __file__,
        partial(seed, opts.mixed, opts.members),
        evidence,
        dependencies=(
            "identifier_benchmark.py",
            "shell_linked_reference.py",
            "shell_linked_paths.py",
        ),
    )
