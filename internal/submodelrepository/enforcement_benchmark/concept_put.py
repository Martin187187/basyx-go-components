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

from concept_create import ConceptCreate, ROUTE, policy
from concept_description_identifiers import seed
from concept_delete import targets
from identity import b64
from run import prepare_read_companion, request, service, timings
from shell_benchmark import arguments, run


class ConceptPut(ConceptCreate):
    def __init__(self, label, width, replace):
        super().__init__(label, width)
        self.replace = replace
        self.prefix = "urn:put:" + ("replace:" if replace else "create:") + label + ":"

    def verified(self, port, token):
        doc = self.document(next(self.ids), "Allowed")
        path = ROUTE + "/" + b64(doc["id"].encode())
        headers = {"If-Match": "*"} if self.replace else {"If-None-Match": "*"}
        status, body, elapsed, etag = request(
            port, token, "PUT", path, doc, headers=headers, timeout=180
        )
        if self.replace:
            correct = status == 204 and body == b""
        else:
            correct = status == 201 and json.loads(body) == doc
        if etag is not None or not correct:
            raise RuntimeError(
                f"BENCH-PUTCD-HTTP unexpected PUT {status}: {body[:500]!r}"
            )
        return elapsed


def evidence(args, cluster, axis, issuer, roots, width):
    results = []
    for profile in args.profile:
        rules = policy(profile, rights=("CREATE", "UPDATE"), route=ROUTE + "/*")
        label = "put-" + axis + "-" + profile
        prepare_read_companion(args, cluster, axis, issuer, rules, label, False)
        with service(args, cluster, axis, issuer, rules, label, False) as port:
            for clients in args.concurrency:
                for replace in (False, True):
                    op_label = f"{profile}-{clients}"
                    op = ConceptPut(op_label, width, replace)
                    count = args.samples + clients
                    if replace:
                        with cluster.connect(axis) as conn:
                            targets(conn, op.prefix, count, width)
                    if profile != "claim":
                        doc = op.document(0, "Denied")
                        status, body, _, _ = request(
                            port,
                            issuer.token("author"),
                            "PUT",
                            ROUTE + "/" + b64(doc["id"].encode()),
                            {**doc, "isCaseOf": []},
                            timeout=180,
                        )
                        if status != 403:
                            raise RuntimeError(
                                f"BENCH-PUTCD-DENIED expected 403, got {status}: {body[:400]!r}"
                            )
                    measured = timings(
                        port, issuer.token("author"), op, clients, args.samples, 1
                    )
                    op.stored(cluster, axis, count)
                    results.append(
                        dict(
                            axis=axis,
                            background_roots=roots,
                            references_per_put=width,
                            replace=replace,
                            policy=profile,
                            rules=len(rules["AllAccessPermissionRules"]["rules"]),
                            **measured,
                        )
                    )
    return results


if __name__ == "__main__":
    args = arguments(
        "put",
        profiles=("claim", "field", "many"),
        description="Measure creating and replacing full Concept Descriptions under the same signed PUT route.",
    )
    run(
        args,
        __file__,
        seed,
        evidence,
        dependencies=(
            "concept_create.py",
            "concept_delete.py",
            "concept_description_identifiers.py",
            "identifier_benchmark.py",
        ),
        writer=True,
    )
