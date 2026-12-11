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

from discovery_asset_links import seed as seed_links
from discovery_asset_lookup import ident
from identity import b64
from run import prepare_read_companion, request, service
from shell_benchmark import arguments, read_rule, run


ROUTE = "/lookup/shells/*"


def seed(cluster, axis, size):
    roots, width = seed_links(cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run(
            "UPDATE specific_asset_id SET descriptor_id=:owner WHERE id=:owner",
            owner=roots,
        )
        conn.run(
            """INSERT INTO resource_revision(kind,identifier,revision)
                VALUES ('discoveryEntry',:id,1),('aasDescriptor',:id,1)""",
            id=ident(roots),
        )
    return roots, width


def rules():
    delete = read_rule("deleter", ROUTE)
    delete["ACL"]["RIGHTS"] = ["DELETE"]
    delete["FILTER"] = {
        "FRAGMENT": "$aasdesc#specificAssetIds[].externalSubjectId",
        "CONDITION": {"$boolean": False},
    }
    reader = read_rule("reader", ROUTE)
    return {"AllAccessPermissionRules": {"rules": [delete, reader]}}


def stored(conn, owner):
    return tuple(
        conn.run(
            """SELECT (SELECT count(*) FROM aas_identifier WHERE id=:owner),
                      (SELECT count(*) FROM specific_asset_id WHERE aasref=:owner),
                      (SELECT count(*) FROM aas_descriptor WHERE descriptor_id=:owner),
                      (SELECT revision FROM resource_revision WHERE kind='discoveryEntry' AND identifier=:id),
                      (SELECT revision FROM resource_revision WHERE kind='aasDescriptor' AND identifier=:id)""",
            owner=owner, id=ident(owner),
        )[0]
    )


def evidence(args, cluster, axis, issuer, roots, width):
    policy = rules()
    if args.engine == "protected":
        prepare_read_companion(args, cluster, axis, issuer, policy, "discovery-delete-" + axis, False)
    path = "/lookup/shells/" + b64(ident(roots).encode())
    observed = {}
    controls = [
        ("read-only", "reader", {"If-Match": "*"}, 403),
        ("stale", "deleter", {"If-Match": '"stale"'}, 412),
        ("already-present", "deleter", {"If-None-Match": "*"}, 412),
        ("authorized", "deleter", {"If-Match": "*"}, 204),
        ("missing", "deleter", {"If-Match": "*"}, 404),
        ("denied-missing", "reader", {"If-Match": "*"}, 403),
    ]
    with service(args, cluster, axis, issuer, policy, axis, False) as port:
        with cluster.connect(axis) as conn:
            before = stored(conn, roots)
            if before != (1, width, 1, 1, 1):
                raise ValueError(f"DISCOVERY-BENCH-DELETE-FIXTURE {before}")
            after = None
            for name, actor, headers, expected in controls:
                status, raw, elapsed, tag = request(
                    port, issuer.token(actor), "DELETE", path,
                    headers=headers, timeout=args.deadline,
                )
                if status != expected or tag or (status == 204 and raw):
                    raise ValueError(f"DISCOVERY-BENCH-DELETE {name} {status} {tag} {raw[:500]}")
                current = stored(conn, roots)
                if name == "authorized":
                    if (current[:3] != (0, 0, 1) or current[-2] != before[-2]
                            or current[-1] <= before[-1]):
                        raise ValueError(f"DISCOVERY-BENCH-DELETE-STATE {current}")
                    after = current
                if current != (after if after else before):
                    raise ValueError(f"DISCOVERY-BENCH-DELETE-STATE {name} {before} {after} {current}")
                observed[name] = dict(status=status, etag=tag, elapsed_ms=elapsed,
                                      commit=current, body=json.loads(raw) if raw else None)
    return [dict(axis=axis, roots=roots, width=width, cases=observed)]


def configure(parser):
    parser.add_argument(
        "--component",
        choices=("discoveryservice", "aasenvironmentservice", "digitaltwinregistryservice"),
        required=True,
    )
    parser.add_argument("--deadline", type=int, default=30)


if __name__ == "__main__":
    args = arguments("delete", description="Check scoped Basic Discovery entry removal", configure=configure)
    args.service_executable = args.component
    args.policy_scope = "submodelrepositoryservice"
    run(
        args, __file__, seed, evidence, writer=True,
        dependencies=("discovery_asset_links.py", "discovery_asset_lookup.py", "identifier_benchmark.py"),
    )
