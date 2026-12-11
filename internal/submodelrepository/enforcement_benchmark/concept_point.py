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
import json

from concept_description_identifiers import TARGET, seed
from identifier_benchmark import equals
from identity import b64
from run import (
    Read,
    check_read_validator,
    json_bytes,
    prepare_read_companion,
    request,
    service,
    timings,
)
from shell_benchmark import arguments, check_grants, read_rule, run

ROUTE = "/concept-descriptions/" + b64(TARGET.encode())


def evidence(args, cluster, axis, issuer, roots, width):
    masked = read_rule("masked", ROUTE)
    masked["FILTER"] = {"FRAGMENT": "$cd#idShort", "CONDITION": {"$boolean": False}}
    selected = read_rule("selected", ROUTE)
    selected["FORMULA"] = {
        "$and": [selected["FORMULA"], equals("$cd#idShort", "Target")]
    }
    rules = {
        "AllAccessPermissionRules": {
            "rules": [read_rule("visible", ROUTE), masked, selected]
        }
    }
    prepare_read_companion(args, cluster, axis, issuer, rules, "point-" + axis, False)
    if args.engine == "protected":
        check_grants(cluster, axis, ("concept_description",))
    expected = {
        "id": TARGET,
        "idShort": "Target",
        "modelType": "ConceptDescription",
        "isCaseOf": [
            {
                "type": "ExternalReference",
                "keys": [{"type": "GlobalReference", "value": f"urn:related:{n}"}],
            }
            for n in range(1, width + 1)
        ],
    }
    rows = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        if request(port, issuer.token("ungranted"), path=ROUTE)[0] != 403:
            raise RuntimeError("BENCH-CDREAD-DENIAL expected 403")
        for actor in args.profile:
            want = dict(expected)
            if actor == "masked":
                del want["idShort"]
            read = Read("GET", ROUTE, None, want)
            token = issuer.token(actor)
            status, body, _, etag = read.send(port, token)
            if status != 200 or json.loads(body) != want:
                raise RuntimeError(f"BENCH-CDREAD-RESULT unexpected response {status}, {body[:400]!r}")
            wire_sha256 = hashlib.sha256(body).hexdigest()
            wire_bytes = len(body)
            del body
            contents = json_bytes(want)
            validator = check_read_validator(port, token, read, len(contents))
            for clients in args.concurrency:
                rows.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        references=width,
                        actor=actor,
                        response_bytes=len(contents),
                        response_sha256=hashlib.sha256(contents).hexdigest(),
                        wire_bytes=wire_bytes,
                        wire_sha256=wire_sha256,
                        etag=etag,
                        conditional_get=validator,
                        **timings(port, token, read, clients, args.samples, 1),
                    )
                )
    return rows


if __name__ == "__main__":
    args = arguments(
        "concept-point",
        profiles=("visible", "masked", "selected"),
        description="Measure a Concept Description point read over independent directory and document widths.",
    )
    run(
        args,
        __file__,
        seed,
        evidence,
        dependencies=("concept_description_identifiers.py", "identifier_benchmark.py"),
    )
