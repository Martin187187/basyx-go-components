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

import hashlib
import itertools
import json

from concept_description_identifiers import seed
from identifier_benchmark import equals
from run import json_bytes, prepare_read_companion, request, service, timings
from shell_benchmark import arguments, read_rule, run

ROUTE = "/concept-descriptions"


def policy(profile, rights=("CREATE",), route=ROUTE):
    author = read_rule("author", route)
    author["ACL"]["RIGHTS"] = list(rights)
    author["FILTER"] = {"FRAGMENT": "$cd#idShort", "CONDITION": {"$boolean": False}}
    if profile != "claim":
        author["FORMULA"] = {
            "$and": [author["FORMULA"], equals("$cd#idShort", "Allowed")]
        }
    rules = [author]
    if profile == "many":
        for i in range(999):
            other = read_rule(f"peer-{i}", route)
            other["ACL"]["RIGHTS"] = list(rights)
            rules.append(other)
    return {"AllAccessPermissionRules": {"rules": rules}}


class ConceptCreate:
    def __init__(self, label, width):
        self.prefix = "urn:created:" + label + ":"
        self.ids = itertools.count()
        self.references = [
            {
                "type": "ExternalReference",
                "keys": [{"type": "GlobalReference", "value": f"urn:related:{i}"}],
            }
            for i in range(width)
        ]

    def document(self, suffix, name):
        return {
            "id": self.prefix + str(suffix),
            "idShort": name,
            "modelType": "ConceptDescription",
            "isCaseOf": self.references,
        }

    def verified(self, port, token):
        doc = self.document(next(self.ids), "Allowed")
        status, body, elapsed, _ = request(port, token, "POST", ROUTE, doc, timeout=180)
        if status != 201 or json.loads(body) != doc:
            raise RuntimeError(
                f"BENCH-CREATECD-HTTP unexpected creation response for {doc['id']}, HTTP {status}, "
                + (
                    body[:700].decode(errors="replace")
                    if status != 201
                    else "response document differs"
                )
            )
        return elapsed

    def stored(self, cluster, axis, count):
        with cluster.connect(axis) as conn:
            actual = conn.run(
                """
                SELECT count(*), count(*) FILTER (WHERE cd.id_short='Allowed' AND cd.data->>'id'=cd.id
                    AND cd.data->'isCaseOf'=CAST(:refs AS jsonb) AND rr.revision>0)
                FROM public.concept_description cd LEFT JOIN public.resource_revision rr
                  ON rr.kind='conceptDescription' AND rr.identifier=cd.id
                WHERE cd.id LIKE :pattern""",
                refs=json_bytes(self.references).decode(),
                pattern=self.prefix + "%",
            )[0]
        if list(actual) != [count, count]:
            raise RuntimeError(
                f"BENCH-CREATECD-STORAGE expected {count} committed documents and revisions, got {actual}"
            )


def evidence(args, cluster, axis, issuer, roots, width):
    rows = []
    for profile in args.profile:
        rules = policy(profile)
        prepare_read_companion(
            args, cluster, axis, issuer, rules, axis + "-" + profile, False
        )
        author, outsider = issuer.token("author"), issuer.token("ungranted")
        with service(
            args, cluster, axis, issuer, rules, axis + "-" + profile, False
        ) as port:
            for clients in args.concurrency:
                op = ConceptCreate(f"{profile}-{clients}", width)
                denied = op.document("denied", "Disallowed")
                if (
                    request(port, outsider, "POST", ROUTE, {**denied, "isCaseOf": []})[
                        0
                    ]
                    != 403
                ):
                    raise RuntimeError("BENCH-CREATECD-ACTOR expected 403")
                if (
                    profile != "claim"
                    and request(
                        port, author, "POST", ROUTE, {**denied, "isCaseOf": []}
                    )[0]
                    != 403
                ):
                    raise RuntimeError("BENCH-CREATECD-POLICY denied state accepted")
                measured = timings(port, author, op, clients, args.samples, 1)
                if (
                    request(
                        port,
                        author,
                        "POST",
                        ROUTE,
                        {**op.document(0, "Disallowed"), "isCaseOf": []},
                    )[0]
                    != 409
                ):
                    raise RuntimeError(
                        "BENCH-CREATECD-CONFLICT expected a visible duplicate conflict"
                    )
                op.stored(cluster, axis, args.samples + clients)
                rows.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        proposed_references=width,
                        policy=profile,
                        rules=len(rules["AllAccessPermissionRules"]["rules"]),
                        response_data_sha256=hashlib.sha256(
                            json_bytes(op.references)
                        ).hexdigest(),
                        **measured,
                    )
                )
    return rows


if __name__ == "__main__":
    args = arguments(
        "create",
        profiles=("claim", "field", "many"),
        description="Measure complete Concept Description POSTs across repository size, submitted references and rule count.",
    )
    run(
        args,
        __file__,
        seed,
        evidence,
        dependencies=("concept_description_identifiers.py", "identifier_benchmark.py"),
        writer=True,
    )
