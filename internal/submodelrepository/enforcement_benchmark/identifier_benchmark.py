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
from urllib.parse import urlencode

from identity import b64
from run import (
    Read,
    collect_plans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    timings,
)
from shell_benchmark import check_grants, rows_examined


def verify_page(read, port, token, operation, axis, label):
    try:
        return read.verified(port, token)
    except RuntimeError as err:
        raise RuntimeError(
            f"BENCH-IDQUERY-CASE {operation}/{axis}/{label}: {err}"
        ) from err


def equals(field, value):
    return {"$eq": [{"$field": field}, {"$strVal": value}]}


def identifier_page(
    route, root, identifiers, expected, cursor=None, next_cursor=None, name=None
):
    terms = [equals(root + "#id", value) for value in identifiers]
    condition = terms[0] if len(terms) == 1 else {"$or": terms}
    if name:
        condition = {"$and": [condition, equals(root + "#idShort", name)]}
    path = route + "?limit=2"
    if cursor:
        path += "&cursor=" + b64(cursor.encode())
    metadata = {"resultType": "Identifier"}
    if next_cursor:
        metadata["cursor"] = b64(next_cursor.encode())
    return Read(
        "POST",
        path,
        {"$select": "id", "$condition": condition},
        {"paging_metadata": metadata, "result": expected},
    )


def reference_page(route, key_type, ids, next_id=None, **selectors):
    query = {"limit": 2, **selectors}
    if "cursor" in query:
        query["cursor"] = b64(query["cursor"].encode())
    metadata = {"cursor": b64(next_id.encode())} if next_id else {}
    refs = [
        {"type": "ModelReference", "keys": [{"type": key_type, "value": id_}]}
        for id_ in ids
    ]
    return Read("GET", route + "?" + urlencode(query), None, {"result": refs, "paging_metadata": metadata})


def traces(
    args, cluster, axis, issuer, rules, operations, function, relations, skipped, plan_limits, nested=True
):
    collect_plans(cluster, axis, True, args.engine, nested=nested)
    try:
        with service(args, cluster, axis, issuer, rules, axis + "-trace", False) as port:
            for label, actor, read in operations:
                offset = cluster.log.stat().st_size
                verify_page(read, port, issuer.token(actor), args.operation, axis, label)
                plans = extract_plans(cluster.log, offset)
                path = args.output / f"{axis}-{label}.json.gz"
                with gzip.open(path, "wt") as saved:
                    json.dump(plans, saved, default=str)
                counts = rows_examined(plans, relations)
                if args.engine == "protected":
                    if not any(
                        p.get("Session User") == "sm_protected"
                        and function in p.get("Query Text", "")
                        for p in plans
                    ):
                        raise RuntimeError(
                            "BENCH-IDQUERY-TRACE missing protected identifier projection"
                        )
                    if any(counts[name] for name in skipped) or any(
                        count > plan_limits.get(name,32) for name,count in counts.items()
                    ):
                        raise RuntimeError(f"BENCH-IDQUERY-PLAN {path.name} {counts}")
                yield label, counts
    finally:
        collect_plans(cluster, axis, False, args.engine)


def measure_pages(
    args,
    cluster,
    axis,
    issuer,
    roots,
    width,
    operations,
    rules,
    route,
    function,
    relations,
    skipped,
    *,
    plan_limits=None,
    capture_wire_cache=False,
    nested_trace=True,
):
    cache_probe = capture_wire_cache and cluster.install_cache_probe(axis)
    if args.engine == "protected":
        prepare_read_companion(
            args, cluster, axis, issuer, rules, args.operation + "-" + axis, False
        )
        check_grants(cluster, axis, relations)
    rows = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        denial = request(
            port, issuer.token("ungranted"), operations[0][2].method, route, operations[0][2].body
        )[0]
        if denial != 403:
            raise RuntimeError(f"BENCH-IDQUERY-DENIAL expected 403, got {denial}")
        for label, actor, read in operations:
            token = issuer.token(actor)
            verify_page(read, port, token, args.operation, axis, label)
            digest = hashlib.sha256(
                json.dumps(read.want, sort_keys=True).encode()
            ).hexdigest()
            observation = {}
            if capture_wire_cache:
                status, raw, _, etag = read.send(port, token)
                if status != 200 or json.loads(raw) != read.want:
                    raise RuntimeError(f"BENCH-IDQUERY-WIRE unexpected result in {axis}/{label}")
                observation = {
                    "http_status": status,
                    "response_bytes": len(raw),
                    "wire_sha256": hashlib.sha256(raw).hexdigest(),
                    "etag": etag,
                    "warm_shared_buffers": cluster.cache_state(axis, cache_probe),
                }
            for concurrency in args.concurrency:
                rows.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        target_width=width,
                        case=label,
                        response_sha256=digest,
                        **observation,
                        **timings(port, token, read, concurrency, args.samples, 1),
                    )
                )
    counts = dict(
        traces(
            args, cluster, axis, issuer, rules, operations, function, relations, skipped, plan_limits or {}, nested=nested_trace
        )
    )
    for row in rows:
        row["catalog_rows_examined"] = counts[row["case"]] if nested_trace else None
    return rows
