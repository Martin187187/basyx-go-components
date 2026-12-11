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

"""Measure Concept Description recent changes as roots and payloads grow."""

import gzip
import json
from hashlib import sha256
from urllib.parse import urlencode

from concept_description_identifiers import TARGET
from concept_description_identifiers import seed as seed_roots
from identifier_benchmark import equals
from identity import b64
from run import (
    Read,
    collect_plans,
    extract_plans,
    prepare_read_companion,
    service,
    timings,
)
from shell_benchmark import arguments, read_rule, rows_examined, run

ROUTE = "/concept-descriptions/$recent-changes"
EARLY = "2024-01-02T10:00:00Z"
LATE = "2030-01-01T10:00:00.000000000+0000"
FLOOR = "2030-01-01T10:00:00Z"
INCOMPLETE = "urn:other:1"


def seed(cluster, axis, size):
    roots, width = seed_roots(cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """UPDATE concept_description
               SET data=data||jsonb_build_object('administration',jsonb_strip_nulls(
                 jsonb_build_object('createdAt',CAST(:early AS text),'updatedAt',
                   CASE WHEN id=:target OR id='urn:other:2' THEN CAST(:late AS text)
                        WHEN id<>:incomplete THEN CAST(:early AS text) END)))""",
            early=EARLY,
            late=LATE,
            target=TARGET,
            incomplete=INCOMPLETE,
        )
        conn.run("ANALYZE public.concept_description")
    return roots, width


def operation(cluster, axis, actor, short_name=None, cursor=None, **cutoffs):
    query = {"limit": 2, **cutoffs}
    if cursor:
        query["cursor"] = b64(cursor.encode())
    with cluster.connect(axis) as conn:
        selected = conn.run(
            """SELECT id,data #>> '{administration,createdAt}',
                       data #>> '{administration,updatedAt}'
                FROM concept_description
                WHERE (CAST(:short AS text) IS NULL OR id_short=CAST(:short AS text))
                  AND (CAST(:anchor AS text) IS NULL OR id>=CAST(:anchor AS text))
                  AND ((CAST(:created AS timestamptz) IS NULL
                     AND CAST(:updated AS timestamptz) IS NULL)
                   OR administration_created_at>=CAST(:created AS timestamptz)
                   OR administration_updated_at>=CAST(:updated AS timestamptz))
                ORDER BY id LIMIT 3""",
            short=short_name,
            anchor=cursor,
            created=cutoffs.get("createdFrom"),
            updated=cutoffs.get("updatedFrom"),
        )
    for name in ("createdFrom", "updatedFrom"):
        if name in query and query[name] is None:
            query.pop(name)
    page = {
        "result": [
            {"id": a, "createdAt": b, "updatedAt": c}
            for a, b, c in selected[:2]
            if b and c
        ],
        "paging_metadata": {"cursor": b64(selected[2][0].encode())}
        if len(selected) > 2
        else {},
    }
    return actor, Read("GET", ROUTE + "?" + urlencode(query), None, page)


def policy(additional):
    rules = [read_rule("claim", ROUTE)]
    for actor, name in (("common", "Other"), ("rare", "Target")):
        rule = read_rule(actor, ROUTE)
        rule["FORMULA"] = {"$and": [rule["FORMULA"], equals("$cd#idShort", name)]}
        rules.append(rule)
    rules.extend(read_rule(f"irrelevant-{n}", ROUTE) for n in range(additional))
    return {"AllAccessPermissionRules": {"rules": rules}}


def evidence(args, cluster, axis, issuer, roots, width):
    rules = policy(args.additional_rules)
    cases = {
        "claim": operation(cluster, axis, "claim"),
        "common-name": operation(cluster, axis, "common", "Other"),
        "rare-name": operation(cluster, axis, "rare", "Target"),
        "sparse-cutoffs": operation(
            cluster, axis, "claim", cursor=TARGET, createdFrom=FLOOR, updatedFrom=FLOOR
        ),
    }
    prepare_read_companion(args, cluster, axis, issuer, rules, axis, False)
    if args.trace_db:
        collect_plans(cluster, axis, True, args.engine)
    try:
        with service(args, cluster, axis, issuer, rules, axis, False) as port:
            return [
                measure(
                    args,
                    cluster,
                    port,
                    issuer.token(actor),
                    axis,
                    roots,
                    width,
                    label,
                    read,
                )
                for label, (actor, read) in cases.items()
            ]
    finally:
        if args.trace_db:
            collect_plans(cluster, axis, False, args.engine)


def measure(args, cluster, port, token, axis, roots, width, label, read):
    offset = cluster.log.stat().st_size
    status, raw, _, tag = read.send(port, token)
    if status != 200 or json.loads(raw) != read.want or tag:
        raise RuntimeError(
            f"BENCH-CDRECENT-RESULT {label}: {status} {tag} {raw[:400]!r}"
        )
    proofs = None
    samples = []
    if args.trace_db:
        plans = extract_plans(cluster.log, offset)
        with gzip.open(
            args.output / (axis + "-" + label + "-nested-plans.json.gz"), "wt"
        ) as saved:
            json.dump(plans, saved, default=str)
        proofs = rows_examined(plans, ("concept_description",))
    else:
        samples = [
            timings(port, token, read, clients, args.samples, 1)
            for clients in args.concurrency
        ]
    normalized = json.dumps(read.want, sort_keys=True, separators=(",", ":")).encode()
    return dict(
        axis=axis,
        roots=roots,
        width=width,
        case=label,
        policy_rules=args.additional_rules + 3,
        status=status,
        etag=tag,
        response_sha256=sha256(normalized).hexdigest(),
        rows_examined=proofs,
        timings=samples,
    )


def configure(parser):
    parser.add_argument("--additional-rules", type=int, default=0)
    parser.add_argument("--trace-db", action="store_true")
    parser.add_argument(
        "--service",
        choices=("aasenvironmentservice", "conceptdescriptionrepositoryservice"),
        default="aasenvironmentservice",
    )


if __name__ == "__main__":
    opts = arguments("concept-recent", description=__doc__, configure=configure)
    opts.policy_scope = "submodelrepositoryservice"
    opts.service_executable = opts.service
    run(opts, __file__, seed, evidence)
