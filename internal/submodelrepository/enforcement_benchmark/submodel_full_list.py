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


import base64
import copy
import hashlib
import http.client
import itertools
import json
import random
import re
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from urllib.parse import parse_qsl, urlencode

from fixture import has_inline_owner
from identifier_benchmark import equals
from identity import b64
from run import (
    collect_plans,
    extract_plans,
    prepare_read_companion,
    request,
    service,
    setup_viewer,
    timing_summary,
    timings,
)
from shell_benchmark import arguments, read_rule, run

ROUTE = "/submodels"
PREFIX = "urn:page:model:"
LEGACY_VISIBLE_ROOT_ELEMENTS = 100
CUTOFF = "2024-06-01T12:00:00.123456Z"
MIXED_REFERENCE = {
    "type": "ExternalReference",
    "keys": [{"type": "GlobalReference", "value": "urn:fixture:temperature"}],
}


def root_id(index):
    return PREFIX + f"{index:08d}"


def value_string(count):
    raw = random.Random(9718).randbytes(count)
    return base64.urlsafe_b64encode(raw).decode()[:count]


def add_mixed_leaves(conn):
    conn.run(
        """WITH leaves AS (
            INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
            SELECT s.id,v.label,v.label,v.kind,v.place,0 FROM submodel s
            CROSS JOIN (VALUES('SBlob',15,1),('SFile',16,2),('SLanguages',12,7),('SLanguagesEmpty',12,8),('SReference',14,9),('SReferenceEmpty',14,10),('SRange',13,3),('SRangeMax',13,4),('SRangeMin',13,5),('SSkill',23,6)) v(label,kind,place)
            WHERE s.submodel_identifier=:id RETURNING id,id_short,model_type), blobs AS (
            INSERT INTO blob_element(id,content_type,value) SELECT id,'application/octet-stream',decode('010203','hex') FROM leaves WHERE model_type=15), files AS (
            INSERT INTO file_element(id,content_type,value) SELECT id,'text/plain','/files/readme.txt' FROM leaves WHERE model_type=16), translations AS (
            INSERT INTO multilanguage_property_value(submodel_element_id,language,text)
            SELECT l.id,t.lang,t.val FROM leaves l CROSS JOIN (VALUES('en','Temperature'),('de','Wärme')) t(lang,val)
            WHERE l.id_short='SLanguages' ORDER BY l.id,t.lang DESC), definitions AS (
            INSERT INTO multilanguage_property_payload(submodel_element_id,value_id_payload)
            SELECT l.id,jsonb_build_array(CAST(:reference AS jsonb)) FROM leaves l WHERE l.id_short='SLanguages'), references_ AS (
            INSERT INTO reference_element(id,value)
            SELECT l.id,CASE WHEN l.id_short='SReference' THEN CAST(:reference AS jsonb) END FROM leaves l WHERE l.model_type=14)
            INSERT INTO range_element(id,value_type,min_num,max_num)
            SELECT id,16,CASE id_short WHEN 'SRange' THEN 1 WHEN 'SRangeMin' THEN 0 END,
              CASE id_short WHEN 'SRange' THEN 7 WHEN 'SRangeMax' THEN 0 END FROM leaves WHERE model_type=13""",
        id=root_id(2),
        reference=json.dumps(MIXED_REFERENCE),
    )


def expected_mixed_leaves(show_value, with_blob):
    blob = {
        "modelType": "Blob",
        "idShort": "SBlob",
        "contentType": "application/octet-stream",
    }
    file = {"modelType": "File", "idShort": "SFile", "contentType": "text/plain"}
    if show_value:
        file["value"] = "/files/readme.txt"
        if with_blob:
            blob["value"] = "AQID"
    languages = {
        "modelType": "MultiLanguageProperty",
        "idShort": "SLanguages",
        "valueId": MIXED_REFERENCE,
    }
    target = {"modelType": "ReferenceElement", "idShort": "SReference"}
    if show_value:
        languages["value"] = [
            {"language": "en", "text": "Temperature"},
            {"language": "de", "text": "Wärme"},
        ]
        target["value"] = MIXED_REFERENCE
    return [
        blob,
        file,
        languages,
        {"modelType": "MultiLanguageProperty", "idShort": "SLanguagesEmpty"},
        {
            "modelType": "Range",
            "idShort": "SRange",
            "valueType": "xs:int",
            "min": "1",
            "max": "7",
        },
        {
            "modelType": "Range",
            "idShort": "SRangeMax",
            "valueType": "xs:int",
            "max": "0",
        },
        {
            "modelType": "Range",
            "idShort": "SRangeMin",
            "valueType": "xs:int",
            "min": "0",
        },
        target,
        {"modelType": "ReferenceElement", "idShort": "SReferenceEmpty"},
        {"modelType": "Capability", "idShort": "SSkill"},
    ]


def seed(args, cluster, axis, size):
    roots, width = (size, 1) if axis == "roots" else (4, size)
    with cluster.connect(axis) as conn:
        columns, owner = (
            (",policy_submodel_id", ",submodel_id")
            if has_inline_owner(conn, "public.property_element")
            else ("", "")
        )
        conn.run("SET enable_seqscan=off")
        conn.run(
            """WITH roots AS (
            INSERT INTO submodel(submodel_identifier,id_short)
            SELECT :prefix || lpad(i::text,8,'0'), 'Model' || i FROM generate_series(1,CAST(:n AS integer)) i
            RETURNING id)
            INSERT INTO submodel_payload(submodel_id) SELECT id FROM roots""",
            n=roots,
            prefix=PREFIX,
        )
        if args.point:
            conn.run(
                """INSERT INTO resource_revision(kind,identifier,revision) VALUES
                ('submodel',:first,17),('submodel',:second,21)
                ON CONFLICT(kind,identifier) DO UPDATE SET revision=excluded.revision""",
                first=root_id(1),
                second=root_id(2),
            )
        if "dates" in args.profile:
            conn.run(
                """UPDATE submodel_payload p SET administrative_information_payload=
                     jsonb_build_object(CASE s.submodel_identifier WHEN :first THEN 'createdAt' ELSE 'updatedAt' END,CAST(:stamp AS text))
                   FROM submodel s WHERE s.id=p.submodel_id AND s.submodel_identifier IN (:first,:second)""",
                first=root_id(1),
                second=root_id(2),
                stamp=CUTOFF,
            )
        if args.layout != "flat":
            conn.run(
                """WITH containers AS (
                    INSERT INTO submodel_element(submodel_id,id_short,model_type,idshort_path,position,depth)
                    SELECT id,'Group',CAST(:kind AS integer),'Group',0,0 FROM submodel WHERE submodel_identifier=:id RETURNING id,model_type)
                    INSERT INTO submodel_element_list(id,order_relevant,type_value_list_element,value_type_list_element)
                    SELECT id,true,CAST(:member AS int),CAST(:xsd AS int) FROM containers WHERE model_type=9""",
                id=root_id(1),
                kind=10 if args.layout == "collection" else 9,
                member=11 if args.layout == "range-list" else 10,
                xsd=16 if args.layout == "range-list" else 24,
            )
        conn.run(
            f"""WITH elements AS (
            INSERT INTO submodel_element(submodel_id,parent_sme_id,root_sme_id,id_short,model_type,idshort_path,position,depth)
            SELECT sm.id,parent.id,parent.id,CASE WHEN parent.model_type IS DISTINCT FROM 9 THEN 'P' || lpad(n::text,8,'0') END,
              CASE WHEN parent.model_type=9 THEN CAST(:member_kind AS integer) ELSE 11 END,
              CASE WHEN parent.model_type=9 THEN parent.idshort_path || '[' || (n-1)::text || ']'
                ELSE coalesce(parent.idshort_path || '.','') || 'P' || lpad(n::text,8,'0') END,n-1,CASE WHEN parent.id IS NULL THEN 0 ELSE 1 END
            FROM submodel sm LEFT JOIN submodel_element parent ON parent.submodel_id=sm.id AND parent.idshort_path='Group'
            CROSS JOIN LATERAL generate_series(1,CASE WHEN sm.submodel_identifier=:id
              THEN CAST(:width AS integer) ELSE 1 END) n RETURNING id,submodel_id,position,id_short,model_type), ranges AS (
            INSERT INTO range_element(id,value_type,min_num,max_num)
            SELECT id,16,CASE WHEN position%4 IN (0,2) THEN position END,CASE WHEN position%4 IN (0,3) THEN position+1 END
              FROM elements WHERE model_type=13)
            INSERT INTO property_element(id,value_type,value_text{columns}) SELECT id,24,
              CASE WHEN id_short IS NULL AND length(CAST(:value AS text))>0 THEN left(CAST(:value AS text),-1)||chr(65+position%26)
              ELSE CAST(:value AS text) END{owner} FROM elements WHERE model_type=11""",
            member_kind=13 if args.layout == "range-list" else 11,
            id=root_id(1),
            width=width,
            value=args.value,
        )
        if args.mixed_leaves:
            add_mixed_leaves(conn)
        conn.run("RESET enable_seqscan")
        conn.run("ANALYZE")
        row = conn.run(
            """SELECT (SELECT count(*) FROM submodel), count(*),coalesce(sum(octet_length(value_text)),0),
                (SELECT count(*) FROM range_element r JOIN submodel_element e ON e.id=r.id WHERE e.parent_sme_id IS NOT NULL) FROM property_element"""
        )[0]
        range_members = width if args.layout == "range-list" else 0
        properties = roots - 1 + width - range_members
        if list(row) != [
            roots,
            properties,
            properties * len(args.value),
            range_members,
        ]:
            raise RuntimeError(
                f"BENCH-SMLIST-FIXTURE unexpected stored dimensions {row}"
            )
    return roots, width


def named_values(elements, level):
    values = {}
    count = 0
    for element in elements:
        name, kind = element["idShort"], element["modelType"]
        if kind == "SubmodelElementCollection":
            if level != "core" and "value" not in element:
                continue
            values[name], nested = named_values(element.get("value", []), level)
            count += nested
        elif kind == "SubmodelElementList":
            if level != "core" and "value" not in element:
                continue
            values[name] = [
                {k: int(child[k]) for k in ("min", "max") if k in child}
                if child["modelType"] == "Range"
                else child.get("value")
                for child in element.get("value", [])
            ]
            count += len(values[name])
        elif kind == "Range":
            values[name] = {k: int(element[k]) for k in ("min", "max") if k in element}
        elif kind in ("File", "Blob"):
            values[name] = {
                k: element[k] for k in ("contentType", "value") if k in element
            }
        elif "value" not in element:
            continue
        elif kind == "MultiLanguageProperty":
            values[name] = [
                {v["language"]: v["text"]}
                for v in sorted(element["value"], key=lambda v: v["language"])
            ]
        else:
            values[name] = element["value"]
        count += 1
    return values, count


def point_path(args, index):
    return (
        ROUTE
        + "/"
        + b64(root_id(index).encode())
        + ("" if args.representation == "full" else "/$" + args.representation)
    )


def expected_leaf(args, position, ordered, visible):
    if ordered and args.layout == "range-list":
        interval = {"modelType": "Range", "valueType": "xs:int"}
        if position % 4 in (0, 2):
            interval["min"] = str(position)
        if position % 4 in (0, 3):
            interval["max"] = str(position + 1)
        return interval
    child = {"modelType": "Property", "valueType": "xs:string"}
    if not ordered:
        child["idShort"] = f"P{position + 1:08d}"
    if visible:
        child["value"] = args.value
        if ordered and args.value:
            child["value"] = args.value[:-1] + chr(65 + position % 26)
    return child


class FullPage:
    def __init__(self, args, profile, roots, width, limit, start):
        self.point = args.point
        self.etag = None
        self.path = args.route + f"?limit={limit}"
        if self.point:
            self.path = point_path(args, start)
        if args.representation != "metadata":
            separator = "?" if self.point else "&"
            self.path += f"{separator}level={args.level}&extent={args.extent}"
        if profile == "dates" and not self.point:
            self.path += f"&createdFrom={CUTOFF}&updatedFrom={CUTOFF}"
        if start > 1 and not self.point:
            self.path += "&cursor=" + b64(root_id(start).encode())
        end = min(start + limit, roots + 1)
        self.cursor = (
            b64(root_id(end).encode()) if end <= roots and not self.point else ""
        )
        self.metadata = {"cursor": self.cursor} if self.cursor else {}
        self.result = []
        self.elements = 0
        for i in range(start, end):
            model = {"modelType": "Submodel", "id": root_id(i)}
            if profile != "root-mask":
                model["idShort"] = "Model" + str(i)
            if "dates" in args.profile and i in (1, 2):
                model["administration"] = {
                    "createdAt" if i == 1 else "updatedAt": CUTOFF
                }
            self.result.append(model)
            if args.representation == "metadata":
                continue
            group = args.layout != "flat" and i == 1
            ordered = group and args.layout in ("list", "range-list")
            count = width if i == 1 else 1
            if not group and not self.point:
                count = min(count, LEGACY_VISIBLE_ROOT_ELEMENTS)
            elif group and (profile == "masked" or args.level == "core"):
                count = 0
            children = [
                expected_leaf(args, position, ordered, profile != "masked")
                for position in range(count)
            ]
            if args.mixed_leaves and i == 2:
                children.extend(
                    expected_mixed_leaves(
                        profile != "masked", args.extent == "withBlobValue"
                    )
                )
            returned = len(children)
            if group:
                collection = {
                    "modelType": "SubmodelElementCollection",
                    "idShort": "Group",
                }
                if ordered:
                    collection.update(
                        modelType="SubmodelElementList",
                        orderRelevant=True,
                        typeValueListElement="Range"
                        if args.layout == "range-list"
                        else "Property",
                        valueTypeListElement="xs:int"
                        if args.layout == "range-list"
                        else "xs:string",
                    )
                if children:
                    collection["value"] = children
                children = [collection]
                returned += 1
            if args.representation == "value":
                self.result[-1], returned = named_values(children, args.level)
            else:
                model["submodelElements"] = children
            self.elements += returned
        self.expected = (
            self.result[0]
            if self.point
            else {"paging_metadata": self.metadata, "result": self.result}
        )
        self.digest = None
        self.bytes = 0

    def verified(self, port, token, connection=None):
        status, body, elapsed, etag = request(
            port, token, "GET", self.path, timeout=600, connection=connection,
        )
        if status != 200 or (bool(etag) != self.point):
            raise RuntimeError(
                f"BENCH-SMLIST-HTTP expected full list, HTTP {status}, ETag {etag}: {body[:400]!r}"
            )
        digest = hashlib.sha256(body).hexdigest()
        if self.digest is None:
            observed = json.loads(body)
            if observed != self.expected:
                roots = observed.get("result") or []
                first = roots[0] if roots else {}
                raise RuntimeError(
                    "BENCH-SMLIST-PARITY page differs: "
                    + repr(
                        (
                            observed.get("paging_metadata"),
                            len(roots),
                            len(first.get("submodelElements", [])),
                            list(first),
                            str(first.get("submodelElements", [])[:1])[:450],
                        )
                    )
                )
            self.digest, self.bytes, self.etag = digest, len(body), etag
            if self.point:
                code, cached, _, _ = request(
                    port,
                    token,
                    "GET",
                    self.path,
                    headers={"If-None-Match": etag},
                    timeout=600,
                )
                if code != 304 or cached:
                    raise RuntimeError(
                        f"BENCH-SMPOINT-VALIDATOR unexpected conditional response {code}"
                    )
        elif self.digest != digest or self.etag != etag:
            raise RuntimeError("BENCH-SMLIST-REPEAT authorized response changed")
        return elapsed


def plan_nodes(plan):
    pending = [plan]
    nodes = []
    while pending:
        node = pending.pop()
        pending.extend(reversed(node.get("Plans", [])))
        conditions = (
            "Index Cond",
            "Recheck Cond",
            "Filter",
            "Join Filter",
            "One-Time Filter",
        )
        nodes.append(
            {
                "type": node["Node Type"],
                "relation": node.get("Relation Name"),
                "estimated_rows": node.get("Plan Rows"),
                "actual_rows": node.get("Actual Rows"),
                "rows_removed_by_filter": node.get("Rows Removed by Filter", 0),
                "rows_removed_by_index_recheck": node.get(
                    "Rows Removed by Index Recheck", 0
                ),
                "rows_removed_by_join_filter": node.get("Rows Removed by Join Filter", 0),
                "loops": node.get("Actual Loops"),
                "actual_total_ms_per_loop": node.get("Actual Total Time"),
                "shared_hits": node.get("Shared Hit Blocks", 0),
                "parameterized_condition": any(
                    re.search(r"\$[1-9][0-9]*\b", node.get(k, "")) for k in conditions
                ),
            }
        )
    return nodes


def database_trace(cluster, page, port, token, warmups):
    for _ in range(warmups):
        page.verified(port, token)
    offset = cluster.log.stat().st_size
    elapsed = page.verified(port, token)
    statements = []
    for plan in extract_plans(cluster.log, offset):
        query = plan["Query Text"].replace('"', '')
        operation = next(
            (
                name
                for name in (
                    "read_submodel_page_headers",
                    "read_submodel_value_page",
                    "read_submodel_page_elements",
                    "read_submodel_page",
                    "submodel_list_data",
                    "submodel_element_page_data",
                    "submodel_element_page_value",
                )
                if name in query
            ),
            "other",
        )
        statements.append(
            {
                "operation": operation,
                "role": plan["Session User"],
                "ms": plan["Statement Duration ms"],
                "plan_node": plan["Plan"]["Node Type"],
                "rows": plan["Plan"]["Actual Rows"],
                "shared_hits": plan["Plan"].get("Shared Hit Blocks", 0),
                "shared_reads": plan["Plan"].get("Shared Read Blocks", 0),
                "temp_reads": plan["Plan"].get("Temp Read Blocks", 0),
                "temp_writes": plan["Plan"].get("Temp Written Blocks", 0),
                "nodes": plan_nodes(plan["Plan"]),
            }
        )
    return {
        "prior_verified_reads": 1 + warmups,
        "http_ms": elapsed,
        "statements": statements,
    }


def trace_profile(
    args, cluster, axis, issuer, model, label, profile, selected, width, rows
):
    collect_plans(
        cluster, axis, True, args.engine,
        nested=args.trace_node_timing, node_timing=args.trace_node_timing,
    )
    try:
        with service(
            args, cluster, axis, issuer, model, label + "-plans", profile == "viewer"
        ) as port:
            token = issuer.token("reader")
            for (limit, start), group in itertools.groupby(
                rows, key=lambda row: (row["limit"], row["start"])
            ):
                page = FullPage(args, profile, selected, width, limit, start)
                page.verified(port, token)
                trace = database_trace(cluster, page, port, token, args.trace_after)
                for row in group:
                    if (page.digest, page.bytes, page.etag) != (
                        row["response_sha256"],
                        row["response_bytes"],
                        row["etag"],
                    ):
                        raise RuntimeError(
                            "BENCH-SMLIST-TRACE traced and timed responses differ"
                        )
                    row["database_trace"] = trace
    finally:
        collect_plans(cluster, axis, False, args.engine)


def page_starts(args, selected, limit):
    starts = [1]
    if limit < selected:
        starts.append(limit + 1)
        if 1 < args.continuation_start <= selected - limit:
            starts.append(args.continuation_start)
        if args.late_cursor and selected - limit > limit + 1:
            starts.append(selected - limit)
    return list(dict.fromkeys(starts))


def page_window_fingerprint(path):
    endpoint, _, query = path.partition("?")
    filters = [
        (key, value)
        for key, value in parse_qsl(query, keep_blank_values=True)
        if key != "limit"
    ]
    return hashlib.sha256(f"{endpoint}?{urlencode(filters)}".encode()).hexdigest()


def retained_timings(page, token, ports, connections, clients, samples):
    def measure(index, count):
        port, connection = connections[index]
        return [page.verified(port, token, connection) for _ in range(count)]

    with ThreadPoolExecutor(max_workers=clients) as workers:
        list(workers.map(lambda i: measure(i, 1), range(clients)))
        start = time.perf_counter()
        observed = workers.map(
            lambda i: measure(i, len(range(i, samples, clients))), range(clients)
        )
        durations = list(itertools.chain.from_iterable(observed))
        seconds = time.perf_counter() - start
    by_port = Counter()
    for index, (port, _) in enumerate(connections[:clients]):
        by_port[port] += len(range(index, samples, clients))
    measured = timing_summary(durations, seconds, clients)
    measured["replica_samples"] = [by_port[port] for port in ports]
    return measured


def measure_pages(args, cluster, axis, issuer, roots, width):
    result = []
    with cluster.connect(axis) as conn:
        stored_bytes = conn.run("SELECT pg_database_size(current_database())")[0][0]
    for profile in args.profile:
        viewer = profile == "viewer"
        rule = read_rule("different-reader" if viewer else "reader", args.route)
        if args.point:
            rule["OBJECTS"] = [{"ROUTE": point_path(args, i)} for i in (1, 2)]
        if profile == "field":
            rule["FORMULA"] = {
                "$and": [rule["FORMULA"], equals("$sm#idShort", "Model1")]
            }
        if profile in ("masked", "root-mask"):
            rule["FILTER"] = {
                "FRAGMENT": "$sm#idShort" if profile == "root-mask" else "$sme#value",
                "CONDITION": {"$boolean": False},
            }
        rules = [rule]
        if profile == "many":
            for i in range(999):
                peer = read_rule(f"peer-{i}", args.route)
                peer["OBJECTS"] = rule["OBJECTS"]
                rules.append(peer)
        model = {"AllAccessPermissionRules": {"rules": rules}}
        label = f"full-{axis}-{profile}"
        prepare_read_companion(
            args, cluster, axis, issuer, model, label, viewer, root_id(1)
        )
        profile_rows = []
        with ExitStack() as servers:
            ports = [
                servers.enter_context(
                    service(
                        args, cluster, axis, issuer, model,
                        label if args.replicas == 1 else f"{label}-{index}", viewer,
                    )
                )
                for index in range(args.replicas)
            ]
            port, *replica_ports = ports
            connections = []
            if args.keepalive:
                for instance in itertools.islice(itertools.cycle(ports), max(args.concurrency)):
                    connection = servers.enter_context(
                        closing(http.client.HTTPConnection("127.0.0.1", instance, timeout=600))
                    )
                    connections.append((instance, connection))
            if viewer and args.service_executable == "submodelrepositoryservice":
                setup_viewer(port, issuer, root_id(1))
            token = issuer.token("reader")
            selected = (
                2 if profile == "dates" and args.representation == "full" else roots
            )
            if profile in ("field", "viewer"):
                selected = 1
            if profile == "root-mask" and not args.point:
                empty = FullPage(args, profile, 0, width, 1, 1)
                empty.path += "&idShort=Model1"
                for instance in ports:
                    empty.verified(instance, token)
            for limit in [1] if args.point else args.limits:
                for start in page_starts(args, selected, limit):
                    page = FullPage(args, profile, selected, width, limit, start)
                    for instance in ports:
                        page.verified(instance, token)
                    for clients in args.concurrency:
                        if connections:
                            measured = retained_timings(
                                page, token, ports, connections, clients, args.samples
                            )
                        else:
                            measured = timings(
                                port, token, page, clients, args.samples, 1, replicas=replica_ports
                            )
                        profile_rows.append(
                            dict(
                                axis=axis,
                                layout=args.layout,
                                target="point" if args.point else "page",
                                etag=page.etag,
                                extent=args.extent,
                                representation=args.representation,
                                level=args.level,
                                mixed_leaves=args.mixed_leaves,
                                root_count=roots,
                                members_in_first_model=width,
                                properties_in_first_model=0
                                if args.layout == "range-list"
                                else width,
                                stored_properties=roots
                                - 1
                                + (0 if args.layout == "range-list" else width),
                                range_list_members=width
                                if args.layout == "range-list"
                                else 0,
                                stored_database_bytes=stored_bytes,
                                property_value_bytes=len(args.value),
                                fixture_value_sha256=args.value_sha256,
                                fixture_has_dates="dates" in args.profile,
                                policy=profile,
                                policy_sha256=hashlib.sha256(
                                    json.dumps(model, sort_keys=True).encode()
                                ).hexdigest(),
                                request_sha256=hashlib.sha256(
                                    page.path.encode()
                                ).hexdigest(),
                                page_window_sha256=page_window_fingerprint(page.path),
                                service=args.service_executable,
                                replicas=args.replicas,
                                service_cores=args.service_cores,
                                connections_per_pool=args.connections_per_pool,
                                pagination_max_limit=args.pagination_max_limit,
                                keepalive=args.keepalive,
                                rule_count=len(rules),
                                limit=limit,
                                start=start,
                                returned_submodels=len(page.result),
                                returned_elements=page.elements,
                                response_bytes=page.bytes,
                                response_sha256=page.digest,
                                cursor=page.cursor,
                                timing_traced=False,
                                **measured,
                            )
                        )
        if args.trace_db:
            trace_profile(
                args,
                cluster,
                axis,
                issuer,
                model,
                label,
                profile,
                selected,
                width,
                profile_rows,
            )
        result.extend(profile_rows)
    return result


def page_args(parser):
    parser.add_argument(
        "--point",
        action="store_true",
        help="Read complete addressed Submodels, preserving conditional response behavior",
    )
    parser.add_argument(
        "--representation", choices=("full", "metadata", "value"), default="full"
    )
    parser.add_argument(
        "--layout", choices=("flat", "collection", "list", "range-list"), default="flat"
    )
    parser.add_argument("--level", choices=("core", "deep"), default="deep")
    parser.add_argument("--limits", type=int, nargs="+", default=[1, 8, 32])
    parser.add_argument("--pagination-max-limit", type=int, default=1000)
    parser.add_argument(
        "--late-cursor", action="store_true",
        help="Also read a full page near the end of the identifier order",
    )
    parser.add_argument(
        "--continuation-start", type=int, default=0,
        help="Also use this inclusive starting identifier index when a full page fits",
    )
    parser.add_argument(
        "--replicas", type=int, default=1,
        help="Same-host service processes sharing a database and policy scope",
    )
    parser.add_argument(
        "--service-cores", type=int, default=0,
        help="GOMAXPROCS per service, or 0 for its default",
    )
    parser.add_argument(
        "--connections-per-pool", type=int, default=0,
        help="Open connections per control or reader pool, or 0 for its default",
    )
    parser.add_argument(
        "--keepalive", action="store_true", help="Reuse one HTTP connection per client",
    )
    parser.add_argument("--value-bytes", type=int, default=16)
    parser.add_argument("--mixed-leaves", action="store_true")
    parser.add_argument(
        "--trace-db",
        action="store_true",
        help="Record top-level PostgreSQL statement costs on a separate verified request for each page",
    )
    parser.add_argument(
        "--trace-node-timing",
        action="store_true",
        help="Include nested statements and per-node timings in the separate diagnostic trace",
    )
    parser.add_argument(
        "--trace-after",
        type=int,
        default=0,
        help="Additional verified reads before collecting each diagnostic plan",
    )
    parser.add_argument(
        "--extent",
        choices=("withoutBlobValue", "withBlobValue"),
        default="withoutBlobValue",
    )
    parser.add_argument(
        "--service",
        choices=["submodelrepositoryservice", "aasenvironmentservice"],
        default="submodelrepositoryservice",
    )


def measure_size(args):
    return run(
        args,
        __file__,
        lambda cluster, axis, size: seed(args, cluster, axis, size),
        measure_pages,
        dependencies=("identity.py", "identifier_benchmark.py"),
        manager="viewer" in args.profile,
    )


def measure_sizes(args):
    if len(args.sizes) == 1:
        measure_size(args)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    common = None
    rows = []
    for size in args.sizes:
        fixture_args = copy.copy(args)
        fixture_args.size = size
        fixture_args.output = args.output / f"size-{size}"
        report = measure_size(fixture_args)
        rows.extend(report.pop("rows"))
        if not report["complete"] or (common is not None and report != common):
            raise RuntimeError(
                "BENCH-SMLIST-IDENTITY incomplete or mismatched fixture runs"
            )
        common = report
    (args.output / "results.json").write_text(
        json.dumps({**common, "rows": rows}, indent=2)
    )


if __name__ == "__main__":
    args = arguments(
        "full-list",
        profiles=("visible", "masked", "root-mask", "field", "many", "viewer", "dates"),
        description="Measure ordinary GET /submodels with full authorized representations and continuation pages.",
        configure=page_args,
        multiple_sizes=True,
    )
    if min(args.limits) < 1 or args.value_bytes < 1 or args.continuation_start < 0:
        raise ValueError(
            "BENCH-SMLIST-SIZE require positive page limits and value bytes and a nonnegative continuation start"
        )
    if not max(100, max(args.limits)) <= args.pagination_max_limit <= 2**31 - 2:
        raise ValueError("BENCH-SMLIST-LIMIT page limits must fit the configured maximum")
    if not 1 <= args.replicas <= args.samples or min(
        args.service_cores, args.connections_per_pool
    ) < 0:
        raise ValueError(
            "BENCH-SMLIST-TOPOLOGY require one sample per replica and nonnegative core and connection limits"
        )
    if args.replicas > 1 and args.trace_db:
        raise ValueError("BENCH-SMLIST-TOPOLOGY trace an individual service process")
    if args.keepalive and max(args.concurrency) > args.samples:
        raise ValueError("BENCH-SMLIST-TOPOLOGY each connected client needs a timed sample")
    if args.trace_after < 0 or ((args.trace_after or args.trace_node_timing) and not args.trace_db):
        raise ValueError(
            "BENCH-SMLIST-TRACE warmup and node timing require --trace-db, and warmup must be nonnegative"
        )
    args.route = (
        ROUTE if args.representation == "full" else ROUTE + "/$" + args.representation
    )
    args.service_executable = args.service
    args.service_limits = {"SERVER_PAGINATION_MAXLIMIT": str(args.pagination_max_limit)}
    if args.service_cores:
        args.service_limits["GOMAXPROCS"] = str(args.service_cores)
    if args.connections_per_pool:
        args.service_limits["POSTGRES_MAXOPENCONNECTIONS"] = str(args.connections_per_pool)
    args.value = value_string(args.value_bytes)
    args.value_sha256 = hashlib.sha256(args.value.encode()).hexdigest()
    measure_sizes(args)
