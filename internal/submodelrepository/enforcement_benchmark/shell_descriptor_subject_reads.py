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
from functools import partial
from pathlib import Path
from urllib.parse import urlencode

from identifier_benchmark import equals
from identity import b64
from run import collect_plans, extract_plans, prepare_read_companion, request, service
from shell_benchmark import arguments, check_grants, read_rule, rows_examined, run
from shell_descriptor_identifiers import (
    COMMON,
    RARE,
    SUBJECT,
    SUBJECT_FIELD,
    SUBJECT_IDS,
    seed_subjects,
    subject_dimensions,
)

ROUTE = "/shell-descriptors"
RELATIONS = (
    "aas_descriptor",
    "descriptor",
    "descriptor_payload",
    "specific_asset_id",
    SUBJECT,
    SUBJECT + "_key",
)


def point(identifier):
    return ROUTE + "/" + b64(identifier.encode())


def seed(cluster, axis, size, layout):
    roots, width = seed_subjects(cluster, axis, size, layout=layout)
    with cluster.connect(axis) as conn:
        conn.run(
            """INSERT INTO descriptor_payload(descriptor_id,description_payload,displayname_payload,administrative_information_payload)
            SELECT id,'[]','[]','{}' FROM descriptor"""
        )
        conn.run("ANALYZE descriptor_payload")
    return roots, width


def rules_for(representation):
    paths = (
        [ROUTE]
        if representation == "page"
        else [point(identifier) for identifier in SUBJECT_IDS]
    )
    rules = []
    for actor, needle in (
        ("common", COMMON),
        ("rare", RARE),
        ("masked", RARE),
        ("absent", "urn:subject:absent"),
    ):
        rule = read_rule(actor, paths[0])
        rule["OBJECTS"] = [{"ROUTE": path} for path in paths]
        rule["FORMULA"] = {"$and": [rule["FORMULA"], equals(SUBJECT_FIELD, needle)]}
        if actor == "masked":
            rule["FILTER"] = {
                "FRAGMENT": "$aasdesc#idShort",
                "CONDITION": {"$boolean": False},
            }
        rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


def cases(representation, roots, engine):
    a, b, _, d = SUBJECT_IDS
    if representation == "point":
        for label, actor, identifier, visible in (
            ("rare-target", "rare", d, True),
            ("masked-target", "masked", d, True),
            ("small-common", "common", a, True),
            ("wrong-owner", "common", b, False),
            ("absent-key", "absent", d, False),
        ):
            yield (
                label,
                actor,
                point(identifier),
                ([identifier] if visible else []),
                "",
                (200 if visible else 404),
            )
        return
    rest = [f"urn:other:{i}" for i in range(1, roots - 3)]
    public = sorted([*rest, a, SUBJECT_IDS[2], d])
    for label, actor, visible, start in (
        ("common-first", "common", public, 0),
        ("common-next", "common", public, 2),
        ("rare-target", "rare", [d], 0),
        ("masked-target", "masked", [d], 0),
        ("absent-key", "absent", [], 0),
    ):
        query = {"limit": 2}
        if start:
            query["cursor"] = b64(visible[start].encode())
        following = visible[start + 2] if start + 2 < len(visible) else ""
        yield (
            label,
            actor,
            ROUTE + "?" + urlencode(query),
            visible[start : start + 2],
            following,
            200,
        )

    for label, anchor in (("hidden-anchor", b), ("missing-anchor", b + "-absent")):
        identifiers = (
            [SUBJECT_IDS[2], d]
            if label == "hidden-anchor" and engine == "legacy"
            else []
        )
        path = ROUTE + "?" + urlencode({"limit": 2, "cursor": b64(anchor.encode())})
        yield label, "common", path, identifiers, "", 200


def verify_document(doc, identifier, roots, owned_assets, owned_keys, masked):
    if doc.get("id") != identifier or ("idShort" in doc) == masked:
        raise ValueError(
            f"BENCH-SHELLSUBJECT-DOC wrong identifier or idShort visibility for {identifier}"
        )
    owner = (
        SUBJECT_IDS.index(identifier) + roots - 3
        if identifier in SUBJECT_IDS
        else int(identifier.split(":")[-1])
    )
    if not masked and doc["idShort"] != f"Descriptor{owner}":
        raise ValueError("BENCH-SHELLSUBJECT-SHORT wrong descriptor name")
    assets = doc["specificAssetIds"]
    asset_count, key_count = (owned_assets, owned_keys) if owner == roots else (1, 1)
    if len(assets) != asset_count:
        raise ValueError("BENCH-SHELLSUBJECT-ASSETS wrong number of returned assets")
    sequence = []
    for asset in assets:
        if (
            asset["name"] != "part"
            or asset["value"] != RARE
            or asset["externalSubjectId"]["type"] != "ExternalReference"
        ):
            raise ValueError("BENCH-SHELLSUBJECT-ASSET wrong asset or reference")
        sequence.extend(key["value"] for key in asset["externalSubjectId"]["keys"])
    want_last = (
        RARE
        if owner == roots
        else "urn:subject:other"
        if owner == roots - 2
        else COMMON
    )
    if (
        len(sequence) != key_count
        or sequence[-1] != want_last
        or any(key != COMMON for key in sequence[:-1])
    ):
        raise ValueError(
            "BENCH-SHELLSUBJECT-KEYS incorrect ordered keys for this owner"
        )
    return key_count


def verify_response(
    args, raw, expected, next_id, actor, roots, owned_assets, owned_keys
):
    value = json.loads(raw)
    if args.representation == "page":
        metadata = {"cursor": b64(next_id.encode())} if next_id else {}
        if value["paging_metadata"] != metadata:
            raise ValueError("BENCH-SHELLSUBJECT-CURSOR incorrect continuation")
        docs = value["result"]
    else:
        docs = [value]
    if [doc["id"] for doc in docs] != expected:
        raise ValueError("BENCH-SHELLSUBJECT-MEMBERS wrong visible descriptors")
    keys = sum(
        verify_document(
            doc, identifier, roots, owned_assets, owned_keys, actor == "masked"
        )
        for identifier, doc in zip(expected, docs, strict=True)
    )
    return keys, hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def evidence(args, cluster, axis, issuer, roots, width):
    rules = rules_for(args.representation)
    if args.engine == "protected":
        prepare_read_companion(
            args, cluster, axis, issuer, rules, args.operation + "-" + axis, False
        )
        check_grants(cluster, axis, RELATIONS)
    observed = []
    _, assets, keys = subject_dimensions(axis, args.size, args.layout)
    operations = list(cases(args.representation, roots, args.engine))
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        for label, actor, path, ids, next_id, status in operations:
            token = issuer.token(actor)
            got, raw, elapsed, etag = request(
                port, token, path=path, timeout=args.deadline
            )
            if got != status:
                raise ValueError(
                    f"BENCH-SHELLSUBJECT-STATUS {axis}/{label} expected {status}, got {got}: {raw[:300]!r}"
                )
            row = {
                "case": label,
                "axis": axis,
                "roots": roots,
                "target_width": width,
                "status": got,
                "bytes": len(raw),
                "elapsed_ms": elapsed,
                "etag": etag or "",
                "deadline_seconds": args.deadline,
            }
            if status == 200:
                row["returned_keys"], row["json_sha256"] = verify_response(
                    args, raw, ids, next_id, actor, roots, assets, keys
                )
                row["wire_sha256"] = hashlib.sha256(raw).hexdigest()
                if etag and request(
                    port,
                    token,
                    path=path,
                    headers={"If-None-Match": etag},
                    timeout=args.deadline,
                )[:2] != (304, b""):
                    raise ValueError(
                        "BENCH-SHELLSUBJECT-VALIDATOR ordinary cache validator mismatch"
                    )
            observed.append(row)
    trace(args, cluster, axis, issuer, rules, operations, observed)
    return observed


def trace(args, cluster, axis, issuer, rules, operations, observed):
    collect_plans(cluster, axis, True, args.engine, nested=False)
    function = (
        "read_shell_descriptor_page"
        if args.representation == "page"
        else "read_shell_descriptor"
    )
    try:
        with service(
            args, cluster, axis, issuer, rules, axis + "-trace", False
        ) as port:
            for (label, actor, path, _, _, status), row in zip(
                operations, observed, strict=True
            ):
                offset = cluster.log.stat().st_size
                if (
                    request(
                        port, issuer.token(actor), path=path, timeout=args.deadline
                    )[0]
                    != status
                ):
                    raise ValueError(
                        "BENCH-SHELLSUBJECT-TRACE response changed during tracing"
                    )
                plans = extract_plans(cluster.log, offset)
                if args.engine == "protected" and not any(
                    plan.get("Session User") == "sm_protected"
                    and function + "()" in plan.get("Query Text", "")
                    for plan in plans
                ):
                    raise ValueError(
                        "BENCH-SHELLSUBJECT-CREDENTIAL missing signed SQL read through the dedicated login"
                    )
                with gzip.open(args.output / f"{axis}-{label}.json.gz", "wt") as saved:
                    json.dump(plans, saved, default=str)
                row["top_level_rows_examined"] = rows_examined(plans, RELATIONS)
    finally:
        collect_plans(cluster, axis, False, args.engine)


def compare(reference, measured):
    baseline = json.loads(reference.read_text())
    if (
        not baseline.get("complete")
        or not measured.get("complete")
        or baseline["fixed_policy"] != measured["fixed_policy"]
    ):
        raise ValueError(
            "BENCH-SHELLSUBJECT-REFERENCE complete identical workload required"
        )
    fields = (
        "case",
        "axis",
        "roots",
        "target_width",
        "status",
        "returned_keys",
        "json_sha256",
        "wire_sha256",
        "etag",
    )
    for before, after in zip(baseline["rows"], measured["rows"], strict=True):
        if after["case"] == "hidden-anchor":
            if (
                before["case"] != "hidden-anchor"
                or before["status"] != 200
                or after["status"] != 200
                or before["returned_keys"] < 1
                or after["returned_keys"] != 0
            ):
                raise ValueError(
                    "BENCH-SHELLSUBJECT-APPROVED hidden cursor must conceal existence"
                )
            continue
        if any(before.get(field) != after.get(field) for field in fields):
            raise ValueError(
                f"BENCH-SHELLSUBJECT-PARITY wire, shape or validator mismatch in {after['axis']}/{after['case']}"
            )


def configure(parser):
    parser.add_argument("--representation", choices=("point", "page"), required=True)
    parser.add_argument("--layout", choices=("keys", "assets"), default="keys")
    parser.add_argument("--deadline", type=int, default=30)
    parser.add_argument("--compare", type=Path)


if __name__ == "__main__":
    args = arguments("ordinary-shell-descriptor-subject", configure=configure)
    args.policy_scope = "submodelrepositoryservice"
    args.service_executable = "aasregistryservice"
    args.operation += "-" + args.representation + "-" + args.layout
    result = run(
        args,
        __file__,
        partial(seed, layout=args.layout),
        evidence,
        dependencies=("identifier_benchmark.py", "shell_descriptor_identifiers.py"),
    )
    if args.compare:
        compare(args.compare, result)
