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


import gzip
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from discovery_asset_lookup import FIELD, RELATIONS, ident
from discovery_asset_lookup import seed as seed_lookups
from identifier_benchmark import equals
from identity import b64
from run import (
    collect_plans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    timings,
)
from shell_benchmark import arguments, check_grants, read_rule, rows_examined, run


def seed(cluster, axis, size):
    dimensions = seed_lookups(cluster, axis, size)
    with cluster.connect(axis) as connection:
        connection.run(
            "UPDATE specific_asset_id_external_subject_id_reference_key SET type=11 WHERE value='PUBLIC_READABLE'"
        )
    return dimensions


@dataclass(frozen=True)
class VerifiedPoint:
    path: str
    status: int
    wire_sha256: str | None
    etag: str | None
    error_code: str | None
    deadline: int

    def verified(self, port, token):
        status, raw, elapsed, tag = request(
            port, token, path=self.path, timeout=self.deadline
        )
        equal = (
            hashlib.sha256(raw).hexdigest() == self.wire_sha256
            if status == 200
            else json.loads(raw)["messages"][0]["correlationId"] == self.error_code
        )
        if status != self.status or tag != self.etag or not equal:
            raise ValueError(
                f"DISCOVERY-BENCH-REPEAT response changed on repeated addressed read {status}"
            )
        return elapsed


def rules():
    access = []
    for actor in ("all", "mask", "visible-key", "wrong-key"):
        rule = read_rule(actor, "/lookup/shells/*")
        if actor in ("visible-key", "wrong-key"):
            key = "PUBLIC_READABLE" if actor == "visible-key" else "unrelated"
            rule["FORMULA"] = {"$and": [rule["FORMULA"], equals(FIELD, key)]}
        if actor == "mask":
            rule["FILTER"] = {
                "FRAGMENT": "$aasdesc#specificAssetIds[].externalSubjectId",
                "CONDITION": {"$boolean": False},
            }
        access.append(rule)
    return {"AllAccessPermissionRules": {"rules": access}}


def cases(roots):
    return [
        ("small", "all", 1),
        ("masked", "mask", 1),
        ("entry-key", "visible-key", 1),
        ("wrong-owner", "visible-key", 2),
        ("missing-key", "wrong-key", 1),
        ("wide", "all", roots),
        ("missing", "all", roots + 1),
        ("no-rights", "none", 1),
    ]


def expected(case, roots, width, engine):
    name, actor, number = case
    if name in ("wrong-owner", "missing-key"):
        return (404, None) if engine == "protected" else (200, [])
    if name == "missing":
        return 404, None
    if name == "no-rights":
        return 403, None
    assets = [{"name": "part", "value": "common"}]
    if number == 1:
        badge = {"name": "badge", "value": "public"}
        if actor != "mask":
            badge["externalSubjectId"] = {
                "type": "ExternalReference",
                "keys": [{"type": "GlobalReference", "value": "PUBLIC_READABLE"}],
            }
        assets.extend([badge, {"name": "globalAssetId", "value": "shared"}])
    if number == roots:
        assets.append({"name": "mark", "value": "rare"})
        assets.extend({"name": "extra", "value": str(i)} for i in range(1, width - 1))
    return 200, assets


def exercise(args, port, issuer, case, roots, width):
    name, actor, number = case
    path = "/lookup/shells/" + b64(ident(number).encode())
    status, wanted = expected(case, roots, width, args.engine)
    token = issuer.token(actor)
    actual, raw, elapsed, tag = request(port, token, path=path, timeout=args.deadline)
    if actual != status or bool(tag) != (actual == 200):
        raise ValueError(
            f"DISCOVERY-BENCH-POINT {name} expected {status} and its validator, got {actual}"
        )
    if actual == 200:
        if json.loads(raw) != wanted:
            raise ValueError(
                f"DISCOVERY-BENCH-POINT {name} differed in count, order or projected fields"
            )
        repeated, body, _, second = request(
            port,
            token,
            path=path,
            headers={"If-None-Match": tag},
            timeout=args.deadline,
        )
        if repeated != 304 or body or second != tag:
            raise ValueError(f"DISCOVERY-BENCH-VALIDATOR {name} returned {repeated}")
    return {
        "case": name,
        "status": actual,
        "returned_assets": len(wanted) if wanted is not None else 0,
        "elapsed_ms": elapsed,
        "bytes": len(raw),
        "etag": tag,
        "wire_sha256": hashlib.sha256(raw).hexdigest() if actual < 400 else None,
        "error_code": None
        if actual < 400
        else json.loads(raw)["messages"][0]["correlationId"],
    }


def evidence(args, cluster, axis, issuer, roots, width):
    policy = rules()
    if args.engine == "protected":
        prepare_read_companion(
            args, cluster, axis, issuer, policy, "point-" + axis, False
        )
        check_grants(cluster, axis, RELATIONS)
    observed = []
    with service(args, cluster, axis, issuer, policy, axis, False) as port:
        for case in cases(roots):
            row = exercise(args, port, issuer, case, roots, width)
            checked = VerifiedPoint(
                "/lookup/shells/" + b64(ident(case[2]).encode()),
                row["status"],
                row["wire_sha256"],
                row["etag"],
                row["error_code"],
                args.deadline,
            )
            row["http"] = [
                timings(port, issuer.token(case[1]), checked, clients, args.samples, 1)
                for clients in args.concurrency
            ]
            observed.append(
                dict(
                    row,
                    axis=axis,
                    roots=roots,
                    target_width=width,
                    deadline_seconds=args.deadline,
                )
            )
    collect_plans(cluster, axis, True, args.engine, nested=False)
    try:
        with service(
            args, cluster, axis, issuer, policy, axis + "-trace", False
        ) as port:
            for case, row in zip(cases(roots), observed, strict=True):
                if case[0] not in ("small", "wide", "wrong-owner"):
                    continue
                offset = cluster.log.stat().st_size
                exercise(args, port, issuer, case, roots, width)
                plans = extract_plans(cluster.log, offset)
                if args.engine == "protected" and not any(
                    p.get("Session User") == "sm_protected"
                    and "read_discovery_asset_links()" in p.get("Query Text", "")
                    for p in plans
                ):
                    raise ValueError(
                        "DISCOVERY-BENCH-CREDENTIAL restricted payload operation missing"
                    )
                with gzip.open(
                    args.output / f"{axis}-{case[0]}.json.gz", "wt"
                ) as stream:
                    json.dump(plans, stream, default=str)
                row["top_level_rows_examined"] = rows_examined(plans, RELATIONS)
    finally:
        collect_plans(cluster, axis, False, args.engine)
    return observed


def compare(reference, measured):
    baseline = json.loads(reference.read_text())
    if (
        not baseline.get("complete")
        or not measured.get("complete")
        or baseline["fixed_policy"] != measured["fixed_policy"]
    ):
        raise ValueError(
            "DISCOVERY-BENCH-REFERENCE finished identical workloads required"
        )
    for before, after in zip(baseline["rows"], measured["rows"], strict=True):
        identity = ("case", "axis", "roots", "target_width")
        if any(before[k] != after[k] for k in identity):
            raise ValueError("DISCOVERY-BENCH-REFERENCE workload dimensions differ")
        if before["case"] in ("wrong-owner", "missing-key"):
            if (
                before["status"] != 200
                or before["returned_assets"]
                or after["status"] != 404
                or after["etag"]
            ):
                raise ValueError(
                    "DISCOVERY-BENCH-HIDDEN unreadable parent must conceal existence"
                )
        elif any(
            before.get(k) != after.get(k)
            for k in ("status", "returned_assets", "wire_sha256", "etag", "error_code")
        ):
            raise ValueError(
                f"DISCOVERY-BENCH-PARITY {before['axis']} {before['case']} differed"
            )


def configure(parser):
    parser.add_argument(
        "--component",
        choices=(
            "discoveryservice",
            "aasenvironmentservice",
            "digitaltwinregistryservice",
        ),
        required=True,
    )
    parser.add_argument("--deadline", type=int, default=30)
    parser.add_argument("--compare", type=Path)


if __name__ == "__main__":
    args = arguments(
        "discovery-addressed",
        description="Verify a normal service's signed addressed asset links on disposable data.",
        configure=configure,
    )
    args.service_executable = args.component
    args.policy_scope = "submodelrepositoryservice"
    args.operation += "-" + args.component
    if args.size < 4:
        raise ValueError(
            "DISCOVERY-BENCH-FIXTURE the four seed entries must be distinct"
        )
    result = run(
        args,
        __file__,
        seed,
        evidence,
        dependencies=("discovery_asset_lookup.py", "identifier_benchmark.py"),
    )
    if args.compare:
        compare(args.compare, result)
