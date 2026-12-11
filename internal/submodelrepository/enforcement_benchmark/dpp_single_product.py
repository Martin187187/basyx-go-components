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

"""Public single-product GET with a scalar passport and independently scoped grants."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from itertools import islice
from urllib.parse import quote

from run import Read, request

ROUTE = "/v1/dppsByProductId/"
RULE_ROUTE = ROUTE + "*"
PASSPORT_ROUTE = "/v1/dpps/"
PRODUCT = "urn:basyx:product:00000003"
METADATA = "urn:basyx:metadata:00000003"
PASSPORT = "urn:basyx:dpp:00000003"
PARTIAL_GRANTS = {"shell", "metadata"}
STRING_HEADERS = {
    "uniqueProductIdentifier": PRODUCT,
    "granularity": "Item",
    "dppSchemaVersion": "1.0.0",
    "dppStatus": "active",
    "economicOperatorId": "benchmark-operator",
}


def add_target_headers(conn):
    [[legacy_datetime]] = conn.run(
        """SELECT EXISTS (
               SELECT FROM information_schema.columns
               WHERE table_schema='public' AND table_name='property_element' AND column_name='value_datetime'
           )"""
    )
    columns = "value_text, value_datetime" if legacy_datetime else "value_text"
    values = (
        "CASE WHEN n.key<>'lastUpdate' THEN n.value END, "
        "CASE WHEN n.key='lastUpdate' THEN n.value::timestamptz END"
        if legacy_datetime
        else "n.value"
    )
    conn.run(
        f"""WITH target AS (
            SELECT id FROM submodel WHERE submodel_identifier=:metadata
        ), names AS (
            SELECT *, row_number() OVER (ORDER BY key) AS pos FROM jsonb_each_text(CAST(:headers AS jsonb))
        ), added AS (
            INSERT INTO submodel_element(submodel_id,id_short,position,model_type,idshort_path,depth)
            SELECT target.id,n.key,n.pos,11,n.key,0 FROM target CROSS JOIN names n RETURNING id,id_short
        ) INSERT INTO property_element(id,value_type,{columns})
            SELECT e.id,CASE WHEN n.key='lastUpdate' THEN 5 ELSE 24 END,{values}
            FROM added e JOIN names n ON n.key=e.id_short""",
        metadata=METADATA,
        headers=json.dumps(
            {**STRING_HEADERS, "lastUpdate": "2026-07-02T03:04:05.123456Z"}
        ),
    )


def field_name(index):
    return f"Extra{index:08d}"


def target_extras(conn, count):
    for first in range(1, count + 1, 5000):
        conn.run(
            """WITH added AS (
               INSERT INTO submodel_element(submodel_id,id_short,position,model_type,idshort_path,depth)
               SELECT s.id,'Extra'||lpad(n::text,8,'0'),8+n,11,'Extra'||lpad(n::text,8,'0'),0
               FROM public.submodel s CROSS JOIN generate_series(CAST(:first AS integer),CAST(:last AS integer)) n
               WHERE s.submodel_identifier=:metadata RETURNING id,id_short
            ) INSERT INTO property_element(id,value_type,value_text)
               SELECT id,24,'reading-'||right(id_short,8) FROM added""",
            first=first,
            last=min(first + 4999, count),
            metadata=METADATA,
        )


def specification_ids(count):
    return [f"urn:specification:{n:08d}" for n in range(count, 0, -1)]


def add_specifications(conn, count):
    if not count:
        return
    root = conn.run(
        """WITH root AS (INSERT INTO submodel_element(submodel_id,id_short,position,model_type,idshort_path,depth)
            SELECT id,'contentSpecificationIds',8,9,'contentSpecificationIds',0 FROM submodel WHERE submodel_identifier=:metadata
            RETURNING id,submodel_id)
            INSERT INTO submodel_element_list(id,order_relevant,type_value_list_element,value_type_list_element)
            SELECT id,false,10,24 FROM root RETURNING id""",
        metadata=METADATA,
    )[0][0]
    for first in range(0, count, 5000):
        conn.run(
            """WITH added AS (
                INSERT INTO submodel_element(submodel_id,parent_sme_id,root_sme_id,position,model_type,idshort_path,depth)
                SELECT s.id,:parent,:parent,n,11,'contentSpecificationIds['||n::text||']',1
                FROM submodel s CROSS JOIN generate_series(CAST(:first AS integer),CAST(:last AS integer)) n
                WHERE s.submodel_identifier=:metadata RETURNING id,position
            ) INSERT INTO property_element(id,value_type,value_text)
                SELECT id,24,'urn:specification:'||lpad((CAST(:n AS integer)-position)::text,8,'0') FROM added""",
            first=first,
            last=min(first + 4999, count - 1),
            metadata=METADATA,
            parent=root,
            n=count,
        )


def projection_plans(plans, role, field_count, authorized):
    """Separate rows returned to this caller from unrelated or discarded business data."""
    ordinary = []
    observed = []
    for plan in plans:
        query = plan["Query Text"].lower()
        if (
            plan["Session User"] != role
            or "jsonb_object_agg(e.id_short," not in query
            or "where e.submodel_id=target" not in query
        ):
            ordinary.append(plan)
            continue
        nodes = [plan["Plan"]]
        visited = {}
        while nodes:
            node = nodes.pop()
            nodes.extend(node.get("Plans", []))
            table = node.get("Relation Name")
            if table is None:
                continue
            if table not in ("submodel_element", "property_element"):
                raise RuntimeError(
                    f"BENCH-DPP-SINGLE-PLAN unexpected projection relation {table}"
                )
            if node.get("Actual Loops", 0) == 0:
                continue
            if table in visited:
                raise RuntimeError(
                    f"BENCH-DPP-SINGLE-PLAN repeated {table} scan in projection"
                )
            loops = node.get("Actual Loops", 0)
            rows = node.get("Actual Rows", 0) * loops
            discarded = (
                sum(
                    node.get(field, 0)
                    for field in (
                        "Rows Removed by Filter",
                        "Rows Removed by Index Recheck",
                    )
                )
                * loops
            )
            if rows != field_count or discarded > 128:
                raise RuntimeError(
                    f"BENCH-DPP-SINGLE-PLAN expected {field_count} requested {table} rows, visited {rows} and discarded {discarded}"
                )
            if node["Node Type"] == "Seq Scan" and loops != 1:
                raise RuntimeError(
                    "BENCH-DPP-SINGLE-PLAN repeated sequential scan of requested Property data"
                )
            visited[table] = {
                "input_rows": rows,
                "discarded_rows": discarded,
                "scan": node["Node Type"],
            }
        if set(visited) != {"submodel_element", "property_element"}:
            raise RuntimeError("BENCH-DPP-SINGLE-PLAN incomplete returned-field audit")
        observed.append(visited)
    if bool(observed) != authorized:
        raise RuntimeError(
            "BENCH-DPP-SINGLE-PLAN projection execution differs from the authorized response"
        )
    return ordinary, observed


def specification_projection_plans(plans, role, count, authorized, masked):
    eligible_plans = []
    ordinary = []
    for plan in plans:
        query = plan["Query Text"].lower()
        is_header = (
            "jsonb_object_agg(e.id_short," in query
            and "where e.submodel_id=target" in query
        )
        is_members = (
            "jsonb_agg(p.value_text order by e.position)" in query
            and "e.parent_sme_id=list_id" in query
        )
        is_roots = (
            "e.submodel_id>=target and e.submodel_id<=target" in query
            and "e.parent_sme_id is null" in query
        )
        if plan["Session User"] != role or not (is_header or is_members or is_roots):
            ordinary.append(plan)
            continue
        nodes = [plan["Plan"]]
        reads = []
        while nodes:
            node = nodes.pop()
            nodes.extend(node.get("Plans", []))
            table = node.get("Relation Name")
            if table is None:
                continue
            if table not in ("submodel_element", "property_element"):
                raise RuntimeError(
                    f"BENCH-DPP-SPECS-RELATION unexpected relation {table}"
                )
            loops = node.get("Actual Loops", 0)
            rows = node.get("Actual Rows", 0) * loops
            discarded = (
                sum(
                    node.get(field, 0)
                    for field in (
                        "Rows Removed by Filter",
                        "Rows Removed by Index Recheck",
                    )
                )
                * loops
            )
            maximum = 8 if masked or is_header or is_roots else count + 8
            if rows + discarded > maximum or (
                "Seq Scan" in node["Node Type"] and rows + discarded > 128
            ):
                raise RuntimeError(
                    f"BENCH-DPP-SPECS-SCAN {table} examined {rows + discarded} rows using {node['Node Type']}"
                )
            reads.append(
                {
                    "relation": table,
                    "returned_rows": rows,
                    "discarded_rows": discarded,
                    "scan": node["Node Type"],
                }
            )
        expected_tables = (
            {"submodel_element"}
            if is_roots
            else {"submodel_element", "property_element"}
        )
        if not is_header and {r["relation"] for r in reads} != expected_tables:
            raise RuntimeError(
                "BENCH-DPP-SPECS-PLAN incomplete target authorization trace"
            )
        if is_roots and sum(r["returned_rows"] for r in reads) != 7:
            raise RuntimeError(
                "BENCH-DPP-SPECS-ROOTS expected exactly seven scalar roots"
            )
        if is_members and (
            sum(
                r["returned_rows"] for r in reads if r["relation"] == "submodel_element"
            )
            != count
            or sum(
                r["returned_rows"] for r in reads if r["relation"] == "property_element"
            )
            != count
        ):
            raise RuntimeError(
                "BENCH-DPP-SPECS-COUNT expected exact ordered list length"
            )
        eligible_plans.append(
            {
                "query": "roots" if is_roots else "members" if is_members else "header",
                "reads": reads,
            }
        )
    if authorized and not any(p["query"] == "roots" for p in eligible_plans):
        raise RuntimeError("BENCH-DPP-SPECS-ROOTS missing fixed root enumeration")
    if authorized:
        headers = [p for p in eligible_plans if p["query"] == "header"]
        if not headers or any(
            sum(
                row["returned_rows"]
                for row in h["reads"]
                if row["relation"] == "property_element"
            )
            != 7
            for h in headers
        ):
            raise RuntimeError(
                "BENCH-DPP-SPECS-HEADER expected seven scalar Property reads in each projection"
            )
    if masked and any(p["query"] == "members" for p in eligible_plans):
        raise RuntimeError(
            "BENCH-DPP-SPECS-MASK hidden specification values were traversed"
        )
    if (
        authorized
        and not masked
        and not any(p["query"] == "members" for p in eligible_plans)
    ):
        raise RuntimeError("BENCH-DPP-SPECS-TRACE missing authorized member projection")
    return ordinary, eligible_plans


def add_reference_payloads(conn, first, last):
    conn.run(
        """INSERT INTO aas_submodel_reference_payload(reference_id,parent_reference_payload)
           SELECT r.id,jsonb_build_object('type','ModelReference','keys',jsonb_build_array(
                  jsonb_build_object('type','Submodel','value',k.value)))
           FROM generate_series(CAST(:first AS integer),CAST(:last AS integer)) i
           JOIN aas a ON a.aas_id='urn:basyx:shell:'||lpad(i::text,8,'0')
           JOIN aas_submodel_reference r ON r.aas_id=a.id
           JOIN aas_submodel_reference_key k ON k.reference_id=r.id AND k.position=0""",
        first=first,
        last=last,
    )


def stored_date(conn):
    rows = conn.run(
        """SELECT coalesce(p.value_text, to_jsonb(p)->>'value_datetime')
           FROM submodel sm JOIN submodel_element e ON e.submodel_id=sm.id
           JOIN property_element p ON p.id=e.id WHERE sm.submodel_identifier=:metadata AND e.id_short='lastUpdate'""",
        metadata=METADATA,
    )
    if len(rows) != 1 or not rows[0][0]:
        raise RuntimeError("BENCH-DPP-DATE expected one populated date property")
    return rows[0][0]


def error_body(code, text):
    return {
        "messages": [
            {
                "messageType": "Error",
                "text": text,
                "code": code,
                "correlationId": "DPP-404-Service-NotFound-" + code,
            }
        ]
    }


@dataclass
class ProductRead(Read):
    status: int
    timeout_seconds: int = 30

    def send(self, port, token):
        return request(
            port, token, self.method, self.path, self.body, timeout=self.timeout_seconds
        )

    def expected_etag(self, _raw):
        return None

    def verified(self, port, token):
        status, raw, elapsed, etag = self.send(port, token)
        if status != self.status or etag != self.expected_etag(raw):
            raise RuntimeError(
                f"BENCH-DPP-SINGLE-STATUS expected {self.status}, received {status} {raw[:500]!r}"
            )
        self.last_wire_bytes = len(raw)
        body = json.loads(raw)
        if self.status in (403, 404):
            for message in body["messages"]:
                stamp = datetime.fromisoformat(message.pop("timestamp"))
                if stamp.tzinfo is None:
                    raise RuntimeError(
                        "BENCH-DPP-SINGLE-TIMESTAMP timestamp must include a zone"
                    )
        if body != self.want:
            if isinstance(body, dict) and max(len(self.want), len(body)) > 128:
                keys = list(
                    islice(
                        (key for key in self.want if self.want[key] != body.get(key)), 3
                    )
                )
                extra = list(islice((key for key in body if key not in self.want), 3))
                raise RuntimeError(
                    f"BENCH-DPP-SINGLE-BODY {self.path} expected {len(self.want)} fields, got {len(body)}; mismatches {keys}, extra {extra}"
                )
            raise RuntimeError(
                f"BENCH-DPP-SINGLE-BODY {self.path} expected {self.want!r}, got {body!r}"
            )
        return elapsed


def product_reads(profile, last_update, extra_fields=0, specifications=0):
    doc = {
        "digitalProductPassportId": PASSPORT,
        **STRING_HEADERS,
        "lastUpdate": last_update,
    }
    if specifications and profile != "specification_mask":
        doc["contentSpecificationIds"] = specification_ids(specifications)
    if extra_fields and profile not in ("element", "metadata", "shell"):
        doc.update(
            {field_name(i): f"reading-{i:08d}" for i in range(1, extra_fields + 1)}
        )
        if profile == "value":
            del doc[field_name(1)]
    if profile == "value":
        del doc["economicOperatorId"]
    status = 200
    if profile in ("element", "metadata"):
        status = 404
        doc = error_body(
            "DPP-READBYPRODUCT-NOTFOUND",
            f"DPP-READBYPRODUCT-NOTFOUND no DPP for product {PRODUCT}",
        )
    if profile == "shell":
        status = 404
        code = "DPP-RESOLVE-GETSUBMODEL"
        doc = error_body(
            code, f"{code} get submodel {METADATA}: 404 Not Found: {METADATA}"
        )
    path = ROUTE + quote(PRODUCT, safe="")
    return [
        ProductRead("GET", path, None, doc, status),
        ProductRead(
            "GET",
            path + "?representation=full",
            None,
            {**doc, "elements": []} if status == 200 else doc,
            status,
        ),
    ]


class PassportRead(ProductRead):
    def expected_etag(self, raw):
        if self.status != 200 or len(raw) > 16 << 20:
            return None
        members = f"dpp:{PASSPORT}|aas:{PASSPORT}=5|submodel:{METADATA}=9"
        scope = hashlib.sha256(members.encode()).hexdigest()[:16]
        representation = hashlib.sha256(raw).hexdigest()[:16]
        return f'"9-{scope}-{representation}"'

    def verify_conditional(self, port, token):
        if self.status != 200:
            return
        status, raw, _, etag = self.send(port, token)
        expected = self.expected_etag(raw)
        if status != 200 or etag != expected:
            raise RuntimeError(
                "BENCH-DPP-PASSPORT-VALIDATOR invalid resource or representation validator"
            )
        if expected is not None:
            status, raw, _, received = request(
                port,
                token,
                self.method,
                self.path,
                headers={"If-None-Match": expected},
                timeout=self.timeout_seconds,
            )
            if status != 304 or raw or received != expected:
                raise RuntimeError("BENCH-DPP-PASSPORT-304 invalid conditional read")


def prepare_passport_target(conn):
    updated = conn.run(
        "UPDATE public.aas SET aas_id=:id WHERE aas_id='urn:basyx:shell:00000003' RETURNING id",
        id=PASSPORT,
    )
    if len(updated) != 1:
        raise RuntimeError("BENCH-DPP-PASSPORT-TARGET expected one shell")
    conn.run(
        """INSERT INTO public.resource_revision(kind,identifier,revision) VALUES ('aas',:id,5),('submodel',:metadata,9)
                ON CONFLICT(kind,identifier) DO UPDATE SET revision=excluded.revision""",
        id=PASSPORT,
        metadata=METADATA,
    )


def passport_reads(profile, last_update, extra_fields=0, specifications=0):
    pages = product_reads(profile, last_update, extra_fields, specifications)
    result = []
    for page in pages:
        _, separator, query = page.path.partition("?")
        path = PASSPORT_ROUTE + quote(PASSPORT, safe="") + separator + query
        want, status = page.want, page.status
        if profile == "metadata":
            status = 403
            want = {
                "messages": [
                    {
                        "code": "403",
                        "correlationId": "Middleware-403-Rules-Forbidden-Denied",
                        "messageType": "Error",
                        "text": "access denied",
                    }
                ]
            }
        if profile == "element":
            want = error_body(
                "DPP-ERROR-UNKNOWN",
                f"404 Not Found: DPP-RESOLVE-METADATA DppMetadata for DPP ID '{PASSPORT}' not found on AAS '{PASSPORT}'",
            )
        result.append(PassportRead("GET", path, None, want, status))
    return result
