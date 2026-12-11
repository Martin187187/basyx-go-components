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
from functools import partial
from heapq import nsmallest
import hashlib
import json
from urllib.parse import urlencode

from concept_description_identifiers import TARGET, seed as seed_roots, toast_blocks
from identifier_benchmark import equals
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
from shell_benchmark import arguments, check_grants, read_rule, rows_examined, run

ROUTE = "/concept-descriptions"
QUERY_ROUTE = "/query/concept-descriptions"
SHORT_NAME = "$cd#idShort"
FIRST = "urn:concept:000"
SPEC = {
    "type": "ExternalReference",
    "keys": [{"type": "GlobalReference", "value": "urn:specification"}],
}
SPEC_ITEM = {
    "dataSpecification": SPEC,
    "dataSpecificationContent": {
        "modelType": "DataSpecificationIec61360",
        "preferredName": [{"language": "en", "text": "Qualified"}],
    },
}


def reference(index):
    return {
        "type": "ExternalReference",
        "keys": [{"type": "GlobalReference", "value": f"urn:related:{index}"}],
    }


def common_references(width):
    return [reference(-index) for index in range(1, width + 1)]


def seed(cluster, axis, size, dense, dense_reference_width=1):
    roots, width = seed_roots(cluster, axis, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """UPDATE concept_description SET id=:id,data=jsonb_set(data,'{id}',to_jsonb(CAST(:id AS text))) WHERE id='urn:other:1'""",
            id=FIRST,
        )
        conn.run(
            """UPDATE concept_description SET data=data||jsonb_build_object('embeddedDataSpecifications',CAST(:spec AS jsonb)) WHERE id=:id""",
            id=TARGET,
            spec=json.dumps([SPEC_ITEM]),
        )
        if dense:
            conn.run(
                """UPDATE concept_description SET data=data||jsonb_build_object('isCaseOf',CAST(:refs AS jsonb))
                WHERE id NOT IN (:first,:target)""",
                refs=json.dumps(common_references(dense_reference_width)),
                first=FIRST,
                target=TARGET,
            )
        conn.run("ANALYZE public.concept_description")
    return roots, width


def api_page(documents, next_id=None, **params):
    values = {"limit": 1, **params}
    if "cursor" in values:
        values["cursor"] = b64(values["cursor"].encode())
    metadata = {"cursor": b64(next_id.encode())} if next_id else {}
    return Read(
        "GET",
        ROUTE + "?" + urlencode(values),
        None,
        {"paging_metadata": metadata, "result": documents},
    )


def fixture_documents(width):
    small = {"id": FIRST, "idShort": "Other", "modelType": "ConceptDescription"}
    wide = {
        "id": TARGET,
        "idShort": "Target",
        "modelType": "ConceptDescription",
        "isCaseOf": [reference(i) for i in range(1, width + 1)],
        "embeddedDataSpecifications": [SPEC_ITEM],
    }
    return small, wide


def workloads(width, roots, guarded, dense, dense_reference_width=1):
    small, wide = fixture_documents(width)
    masked = {k: v for k, v in small.items() if k != "idShort"}
    next_other = "urn:other:10" if roots > 10 else "urn:other:2"
    cases = [
        ("visible-lookahead", "reader", api_page([small], TARGET)),
        ("masked-lookahead", "masked", api_page([masked], TARGET)),
        ("returned-width", "reader", api_page([wide], next_other, cursor=TARGET)),
        ("external-cursor", "reader", api_page([wide], cursor=FIRST, idShort="Target")),
        ("name-selector", "reader", api_page([wide], idShort="Target")),
        ("masked-selector", "masked", api_page([], idShort="Target")),
        ("policy-selector", "selected", api_page([wide])),
        (
            "hidden-cursor",
            "selected",
            api_page([] if guarded else [wide], cursor=FIRST),
        ),
        ("absent-cursor", "selected", api_page([], cursor="urn:concept:missing")),
        (
            "reference-last",
            "reader",
            api_page([wide], isCaseOf=b64(json.dumps(reference(width)).encode())),
        ),
        (
            "reference-absent",
            "reader",
            api_page([], isCaseOf=b64(json.dumps(reference(0)).encode())),
        ),
        (
            "specification",
            "reader",
            api_page([wide], dataSpecificationRef=b64(json.dumps(SPEC).encode())),
        ),
    ]

    if dense:
        first, second = nsmallest(2, (f"urn:other:{i}" for i in range(2, roots)))
        common_doc = {
            "id": first,
            "idShort": "Other",
            "modelType": "ConceptDescription",
            "isCaseOf": common_references(dense_reference_width),
        }
        cases.append(
            (
                "common-reference",
                "reader",
                api_page(
                    [common_doc],
                    second,
                    isCaseOf=b64(json.dumps(reference(-1)).encode()),
                ),
            )
        )
    return cases


def document_page(documents, condition, *, limit=1, next_id=None, filters=()):
    body = {"$condition": condition}
    if filters:
        body["$filters"] = list(filters)
    metadata = {"cursor": b64(next_id.encode())} if next_id else {}
    return Read(
        "POST",
        QUERY_ROUTE + "?" + urlencode({"limit": limit}),
        body,
        {"paging_metadata": metadata, "result": documents},
    )


def document_queries(width, roots, page_size, reference_width=None):
    small, wide = fixture_documents(width)
    masked = {key: value for key, value in small.items() if key != "idShort"}
    any_name = {"$boolean": True}
    target_name = equals(SHORT_NAME, "Target")
    other_name = equals(SHORT_NAME, "Other")
    other_ids = nsmallest(page_size, (f"urn:other:{i}" for i in range(2, roots)))
    common = dict(small)
    if reference_width is not None:
        common["isCaseOf"] = common_references(reference_width)
    page = [small, *(dict(common, id=identifier) for identifier in other_ids)]
    next_id = page[page_size]["id"] if len(page) > page_size else None
    filter_short_name = ({"$fragment": SHORT_NAME, "$condition": target_name},)
    return [
        (
            "query-visible-first",
            "reader",
            document_page([small], any_name, next_id=TARGET),
        ),
        (
            "query-masked-first",
            "masked",
            document_page([masked], any_name, next_id=TARGET),
        ),
        ("query-exact-name", "reader", document_page([wide], target_name)),
        ("query-name-excluded", "masked", document_page([], target_name)),
        ("query-policy-name", "selected", document_page([wide], any_name)),
        (
            "query-filtered-projection",
            "reader",
            document_page([masked], any_name, next_id=TARGET, filters=filter_short_name),
        ),
        (
            "query-dense-matches",
            "reader",
            document_page(page[:page_size], other_name, limit=page_size, next_id=next_id),
        ),
    ]


def evidence(args, cluster, axis, issuer, roots, width):
    route = QUERY_ROUTE if args.document_query else ROUTE
    masked = read_rule("masked", route)
    masked["FILTER"] = {"FRAGMENT": SHORT_NAME, "CONDITION": {"$boolean": False}}
    selected = read_rule("selected", route)
    selected["FORMULA"] = {
        "$and": [selected["FORMULA"], equals(SHORT_NAME, "Target")]
    }
    additional = [read_rule(f"unrelated-{n}", route) for n in range(args.extra_rules)]
    rules = {
        "AllAccessPermissionRules": {
            "rules": [read_rule("reader", route), masked, selected, *additional]
        }
    }
    policy_hash = hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()
    prepare_read_companion(args, cluster, axis, issuer, rules, "publish-" + axis, False)
    if args.engine == "protected":
        check_grants(cluster, axis, ("concept_description",))
    dense_reference_width = getattr(args, "dense_reference_width", 1)
    if args.document_query:
        operations = document_queries(
            width,
            roots,
            args.query_page_size,
            dense_reference_width if args.dense_references else None,
        )
    else:
        operations = workloads(
            width,
            roots,
            args.engine == "protected",
            args.dense_references,
            dense_reference_width,
        )
    before = toast_blocks(cluster, axis)
    with service(
        args, cluster, axis, issuer, rules, axis + "-lookahead", False
    ) as port:
        operations[0][2].verified(port, issuer.token("reader"))
    lookahead_toast_blocks = toast_blocks(cluster, axis) - before
    if args.engine == "protected" and lookahead_toast_blocks:
        raise RuntimeError(
            f"BENCH-CDPAGE-LOOKAHEAD read {lookahead_toast_blocks} payload blocks for the continuation"
        )
    results = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        if operations[0][2].send(port, issuer.token("ungranted"))[0] != 403:
            raise RuntimeError("BENCH-CDPAGE-DENIAL unauthorized collection request")
        for name, actor, operation in operations:
            token = issuer.token(actor)
            status, raw, _, tag = operation.send(port, token)
            if status != 200 or json.loads(raw) != operation.want:
                raise RuntimeError(
                    f"BENCH-CDPAGE-PROJECTION {name}: {status}, {raw[:400]!r}"
                )
            request_payload = json.dumps(
                (operation.method, operation.path, operation.body), sort_keys=True
            ).encode()
            if tag:
                status, body, _, current = request(
                    port,
                    token,
                    operation.method,
                    operation.path,
                    operation.body,
                    headers={"If-None-Match": tag},
                )
                if status != 304 or body or current != tag:
                    raise RuntimeError("BENCH-CDPAGE-ETAG conditional read changed")
            for c in args.concurrency:
                results.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        references=width,
                        dense_references=args.dense_references,
                        dense_reference_width=dense_reference_width,
                        service=args.service,
                        policy_rules=3 + args.extra_rules,
                        policy_sha256=policy_hash,
                        request_sha256=hashlib.sha256(request_payload).hexdigest(),
                        lookahead_toast_blocks=lookahead_toast_blocks,
                        operation=name,
                        returned=len(operation.want["result"]),
                        wire_bytes=len(raw),
                        wire_sha256=hashlib.sha256(raw).hexdigest(),
                        response_sha256=hashlib.sha256(
                            json.dumps(operation.want, sort_keys=True).encode()
                        ).hexdigest(),
                        etag=tag,
                        **timings(port, token, operation, c, args.samples, 1),
                    )
                )
    if args.trace_db:
        collect_plans(cluster, axis, True, args.engine)
        sql_operation = "read_concept_query" if args.document_query else "read_concept_page"
        with service(
            args, cluster, axis, issuer, rules, axis + "-trace", False
        ) as port:
            for name, actor, operation in operations:
                offset = cluster.log.stat().st_size
                operation.verified(port, issuer.token(actor))
                plans = extract_plans(cluster.log, offset)
                if args.engine == "protected" and not any(
                    p.get("Session User") == "sm_protected"
                    and sql_operation in p.get("Query Text", "")
                    for p in plans
                ):
                    raise RuntimeError(
                        "BENCH-CDPAGE-TRACE missing scoped fixed projection"
                    )
                counts = rows_examined(plans, ("concept_description",))
                with gzip.open(args.output / f"{axis}-{name}.json.gz", "wt") as f:
                    json.dump(plans, f, default=str)
                for row in results:
                    if row["operation"] == name:
                        row["traced_relation_rows"] = counts
    return results


if __name__ == "__main__":

    def flags(parser):
        parser.add_argument(
            "--service",
            choices=["aasenvironmentservice", "conceptdescriptionrepositoryservice"],
            default="aasenvironmentservice",
        )
        parser.add_argument("--trace-db", action="store_true")
        parser.add_argument("--dense-references", action="store_true")
        parser.add_argument("--dense-reference-width", type=int, default=1)
        parser.add_argument("--extra-rules", type=int, default=0)
        parser.add_argument(
            "--document-query",
            action="store_true",
            help="Measure the full-document POST query",
        )
        parser.add_argument("--query-page-size", type=int, default=16)

    args = arguments("concept-collection", configure=flags)
    if args.dense_reference_width < 1:
        raise SystemExit("BENCH-CDPAGE-FIXTURE dense reference width must be positive")
    if args.query_page_size < 1:
        raise SystemExit("BENCH-CDPAGE-FIXTURE query page size must be positive")
    if args.document_query:
        args.operation = "concept-document-query"
    args.service_executable = args.service
    args.policy_scope = "submodelrepositoryservice"
    run(
        args,
        __file__,
        partial(
            seed,
            dense=args.dense_references,
            dense_reference_width=args.dense_reference_width,
        ),
        evidence,
        dependencies=("concept_description_identifiers.py", "identifier_benchmark.py"),
    )
