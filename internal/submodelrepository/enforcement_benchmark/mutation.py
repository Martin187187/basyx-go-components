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
from itertools import count
from threading import Lock

from fixture import MODEL, PROPERTY, VALUE
from identity import b64

CREATOR_PROFILES = {"creator", "creator-overlap"}


def select_relationship_schema(conn, scoped, scope="submodelrepositoryservice"):
    if scoped:
        rows = conn.run(
            """
            SELECT set_config('search_path',quote_ident(schema_name)||',public,pg_catalog',false)
            FROM basyx_enforcement.relationship_scope WHERE scope_name=:scope
        """,
            scope=scope,
        )
        if len(rows) != 1:
            raise RuntimeError(
                "BENCH-CREATE-SCOPE expected one migrated relationship scope"
            )


def seed_creator_group(
    cluster,
    axis,
    issuer,
    scoped,
    group="contributors",
    scope="submodelrepositoryservice",
):
    with cluster.connect(axis) as conn:
        select_relationship_schema(conn, scoped, scope)
        conn.run(
            """
            INSERT INTO rebac_grant(object_key,object_type,relation,subject_type,subject_key,subject_issuer,subject_name,created_by)
            VALUES('repository:submodel','repository','creator','group',:key,:issuer,:group_name,'fixture')
        """,
            key="group:" + b64(issuer.encode()) + "." + b64(group.encode()),
            group_name=group,
            issuer=issuer,
        )


def stored_state(cluster, axis):
    with cluster.connect(axis) as conn:
        rows = conn.run(
            """
            SELECT p.value_text, coalesce(r.revision, 0)
            FROM public.submodel sm JOIN public.submodel_element e ON e.submodel_id = sm.id
            JOIN public.property_element p ON p.id = e.id
            LEFT JOIN public.resource_revision r ON r.kind = 'submodel' AND r.identifier = sm.submodel_identifier
            WHERE sm.submodel_identifier = :model AND e.idshort_path = :path
        """,
            model=MODEL,
            path=PROPERTY,
        )
    if len(rows) != 1:
        raise RuntimeError("BENCH-PATCH-STATE expected exactly one string Property")
    return tuple(rows[0])


def history_head(cluster, axis):
    with cluster.connect(axis) as conn:
        rows = conn.run(
            "SELECT history_id,row_hash FROM submodel_history WHERE identifier=:model ORDER BY history_id DESC LIMIT 1",
            model=MODEL,
        )
    return tuple(rows[0]) if rows else (0, "")


def fixture_json_hash(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def snapshot_value(snapshot, siblings):
    if snapshot["id"] != MODEL or snapshot["modelType"] != "Submodel":
        raise RuntimeError("BENCH-PATCH-HISTORY wrong Submodel in stored snapshot")
    elements = snapshot["submodelElements"]
    untouched = [p for p in elements if p["idShort"] != PROPERTY]
    if (
        len(untouched) != len(siblings)
        or {p["idShort"]: p.get("value") for p in untouched} != siblings
    ):
        raise RuntimeError(
            "BENCH-PATCH-HISTORY snapshot differs from unchanged sibling Properties"
        )
    matches = [p for p in elements if p["idShort"] == PROPERTY]
    if len(matches) != 1:
        raise RuntimeError(
            "BENCH-PATCH-HISTORY missing or duplicate target in stored snapshot"
        )
    value = matches[0]["value"]
    matches[0]["value"] = "normalized-benchmark-write"
    return value, fixture_json_hash(snapshot)


def verified_snapshots(cluster, axis, before, confirmed, last_value):
    with cluster.connect(axis) as conn:
        siblings = {
            r[0]: VALUE
            for r in conn.run(
                """
            SELECT e.id_short FROM submodel_element e JOIN submodel s ON s.id=e.submodel_id
            WHERE s.submodel_identifier=:model AND e.id_short<>:property
        """,
                model=MODEL,
                property=PROPERTY,
            )
        }
        rows = conn.run(
            """
            SELECT h.previous_hash,h.row_hash,h.payload_type,h.content_hash,h.payload_hash,p.snapshot
            FROM submodel_history h JOIN submodel_history_payload p USING(history_id)
            WHERE h.identifier=:model AND h.history_id>:first ORDER BY h.history_id
            """,
            model=MODEL,
            first=before[0],
        )
    previous = before[1]
    values, shapes = [], set()
    for parent, row_hash, kind, content_hash, payload_hash, snapshot in rows:
        digest = fixture_json_hash(snapshot)
        if (
            parent != previous
            or len(row_hash) != 64
            or kind != "snapshot"
            or digest != content_hash
            or digest != payload_hash
        ):
            raise RuntimeError(
                "BENCH-PATCH-HISTORY invalid history link or snapshot digest"
            )
        value, shape = snapshot_value(snapshot, siblings)
        values.append(value)
        shapes.add(shape)
        previous = row_hash
    if (
        len(values) != len(confirmed)
        or set(values) != confirmed
        or values[-1:] != [last_value]
        or len(shapes) != 1
    ):
        raise RuntimeError(
            "BENCH-PATCH-HISTORY history does not match the acknowledged writes"
        )
    return {
        "verified_snapshots": len(values),
        "properties_per_snapshot": len(siblings) + 1,
        "last_row_hash": previous,
        "snapshot_shape_sha256": shapes.pop(),
    }


class WriteRevisions:
    def __init__(self, identifier):
        self.target = hashlib.sha256(f"submodel:{identifier}".encode()).hexdigest()[:8]
        self.writes = {}
        self.lock = Lock()

    def etag(self, revision):
        return f'"{revision}-{self.target}"'

    def add(self, value, etag):
        number, separator, _ = (etag or "").removeprefix('"').partition("-")
        if not separator or not number.isascii() or not number.isdecimal():
            raise RuntimeError(f"BENCH-WRITE-ETAG invalid write validator {etag!r}")
        revision = int(number)
        if revision < 1 or etag != self.etag(revision):
            raise RuntimeError(f"BENCH-WRITE-ETAG wrong resource validator {etag!r}")
        with self.lock:
            if revision in self.writes:
                raise RuntimeError(f"BENCH-WRITE-REVISION acknowledged duplicate revision {revision}")
            self.writes[revision] = value

    def check(self, before, revision, value):
        if (not self.writes or min(self.writes) <= before or max(self.writes) != revision
                or self.writes[revision] != value or len(set(self.writes.values())) != len(self.writes)):
            raise RuntimeError("BENCH-WRITE-COMMITTED final value/revision differs from the acknowledged writes")
        return {
            "etag": self.etag(revision),
            "verified_successes": len(self.writes),
            "revision_before": before,
            "revision_after": revision,
        }


class StringPatch:
    def __init__(self, request, path, label, cluster, axis, recording):
        self.history_before = (
            history_head(cluster, axis) if recording == "audit" else None
        )
        self.want = {"status": 204, "body": ""}
        self.request = request
        self.path = path + "/$value"
        self.label = label
        self.axis = axis
        self.cluster = cluster
        self.serial = count(1)
        self.revisions = WriteRevisions(MODEL)
        self.before = stored_state(cluster, axis)

    def send(self, port, token):
        return self.request(port, token, "PATCH", self.path, "ungranted-patch-value")

    def verified(self, port, token):
        value = f"{self.label}-{next(self.serial)}"
        status, raw, elapsed, etag = self.request(
            port, token, "PATCH", self.path, value
        )
        if status != 204 or raw:
            raise RuntimeError(
                f"BENCH-PATCH-RESPONSE unexpected PATCH {status} {raw[:400]!r}"
            )
        self.revisions.add(value, etag)
        return elapsed

    def check_denied(self):
        if (
            self.history_before
            and history_head(self.cluster, self.axis) != self.history_before
        ):
            raise RuntimeError(
                "BENCH-PATCH-DENIEDHISTORY denied PATCH modified history"
            )
        if stored_state(self.cluster, self.axis) != self.before:
            raise RuntimeError(
                "BENCH-PATCH-DENIEDSTATE denied request changed the Property or revision"
            )

    def check_committed(self):
        value, after = stored_state(self.cluster, self.axis)
        witness = self.revisions.check(self.before[1], after, value)
        history = (
            verified_snapshots(
                self.cluster, self.axis, self.history_before, set(self.revisions.writes.values()), value
            )
            if self.history_before
            else {}
        )
        return {
            **history,
            **witness,
            "value_sha256": hashlib.sha256(value.encode()).hexdigest(),
        }


class SubmodelCreate:
    def __init__(
        self,
        request,
        label,
        cluster,
        axis,
        properties,
        shape="flat",
        creator_issuer=None,
        scoped=False,
    ):
        self.want = {
            "status": 201,
            "body": "submitted Submodel",
            "etag": True,
            "properties": properties,
        }
        self.creator_issuer = creator_issuer
        self.scoped = scoped
        if creator_issuer:
            self.want["creator"] = "authenticated reader"
        self.properties = properties
        self.shape = shape
        self.request = request
        self.prefix = f"urn:basyx:benchmark:create:{label}:"
        self.cluster = cluster
        self.axis = axis
        self.serial = count(1)
        self.confirmed = set()
        self.etags = {}

    def body(self, suffix):
        elements = [
            {
                "modelType": "Property",
                "idShort": PROPERTY if i == 1 else f"{PROPERTY}{i}",
                "valueType": "xs:string",
                "value": f"created-{suffix}-{i}",
            }
            for i in range(1, self.properties + 1)
        ]
        if self.shape == "collection":
            elements = [
                {
                    "modelType": "SubmodelElementCollection",
                    "idShort": "Group",
                    "value": elements,
                }
            ]
        return {
            "modelType": "Submodel",
            "id": self.prefix + suffix,
            "idShort": "Allowed",
            "submodelElements": elements,
        }

    def send(self, port, token):
        return self.request(port, token, "POST", "/submodels", self.body("denied"))

    def verified(self, port, token):
        suffix = str(next(self.serial))
        resource = self.body(suffix)
        status, raw, elapsed, etag = self.request(
            port, token, "POST", "/submodels", resource
        )
        if self.creator_issuer:
            resource["administration"] = {
                "creator": {
                    "type": "ExternalReference",
                    "keys": [
                        {
                            "type": "GlobalReference",
                            "value": self.creator_issuer + "|reader",
                        }
                    ],
                }
            }
        if status != 201 or json.loads(raw) != resource or not etag:
            raise RuntimeError(
                f"BENCH-CREATE-RESPONSE unexpected POST {status}, ETag={etag!r}, body={raw[:400]!r}"
            )
        self.confirmed.add(suffix)
        self.etags[suffix] = etag
        return elapsed

    def rows(self):
        with self.cluster.connect(self.axis) as conn:
            return conn.run(
                """
                SELECT s.submodel_identifier, s.id_short, e.idshort_path, e.position, e.model_type, p.value_text, p.value_type, r.revision
                FROM submodel s LEFT JOIN submodel_element e ON e.submodel_id = s.id
                LEFT JOIN property_element p ON p.id = e.id
                LEFT JOIN resource_revision r ON r.identifier = s.submodel_identifier AND r.kind = 'submodel'
                WHERE starts_with(s.submodel_identifier, :prefix) ORDER BY s.submodel_identifier,e.id_short
            """,
                prefix=self.prefix,
            )

    def check_denied(self):
        with self.cluster.connect(self.axis) as conn:
            persisted = conn.run(
                """
                SELECT EXISTS(SELECT FROM public.submodel WHERE starts_with(submodel_identifier,:prefix))
                    OR EXISTS(SELECT FROM public.resource_revision
                        WHERE kind='submodel' AND starts_with(identifier,:prefix))
                """,
                prefix=self.prefix,
            )[0][0]
        if persisted:
            raise RuntimeError(
                "BENCH-CREATE-DENIEDSTATE denied create persisted a Submodel or revision"
            )

    def check_duplicates(self, port, actor, denied):
        before = self.rows()
        body = self.body("1")
        for token, expected in ((actor, 409), (denied, 403)):
            status, raw, _, _ = self.request(port, token, "POST", "/submodels", body)
            if status != expected:
                raise RuntimeError(
                    f"BENCH-CREATE-DUPLICATE expected {expected}, got {status} {raw[:400]!r}"
                )
        if self.rows() != before:
            raise RuntimeError(
                "BENCH-CREATE-DUPSTATE rejected duplicates changed durable state"
            )
        return {"authorized_status": 409, "ungranted_status": 403}

    def verify_owners(self, conn):
        select_relationship_schema(conn, self.scoped)
        rows = conn.run(
            """
            SELECT s.submodel_identifier,g.relation,g.subject_type,g.subject_issuer,g.subject_name,g.subject_key,g.created_by,v.revision
            FROM public.submodel s
            LEFT JOIN rebac_grant g ON g.object_key='submodel:'||s.auth_uuid::text
            LEFT JOIN rebac_object_revision v ON v.object_key='submodel:'||s.auth_uuid::text
            WHERE starts_with(s.submodel_identifier,:prefix)
        """,
            prefix=self.prefix,
        )
        key = "user:" + b64(self.creator_issuer.encode()) + "." + b64(b"reader")
        expected = {
            (
                self.prefix + suffix,
                "owner",
                "user",
                self.creator_issuer,
                "reader",
                key,
                key,
                1,
            )
            for suffix in self.confirmed
        }
        if len(rows) != len(expected) or set(map(tuple, rows)) != expected:
            raise RuntimeError(
                "BENCH-CREATE-OWNERSHIP owner or relationship revision differs"
            )
        return len(rows)

    def check_committed(self):
        rows = self.rows()
        expected = set()
        for suffix in self.confirmed:
            model = self.body(suffix)
            elements = model["submodelElements"]
            path = ""
            if self.shape == "collection":
                expected.add((model["id"], "Allowed", "Group", 0, 10, None, None))
                path = "Group."
                elements = elements[0]["value"]
            for position, item in enumerate(elements):
                expected.add(
                    (
                        model["id"],
                        "Allowed",
                        path + item["idShort"],
                        position,
                        11,
                        item["value"],
                        24,
                    )
                )
        if (
            len(rows) != len(expected)
            or {tuple(r[:-1]) for r in rows} != expected
            or any(not revision or revision <= 0 for *_, revision in rows)
        ):
            raise RuntimeError(
                "BENCH-CREATE-COMMITTED submitted identifiers, typed values or revisions differ"
            )
        ownership = {}
        with self.cluster.connect(self.axis) as conn:
            if self.creator_issuer:
                ownership["verified_owners"] = self.verify_owners(conn)
                for table in ("rebac_grant", "rebac_object_revision"):
                    conn.run(
                        f"""DELETE FROM {table} g USING public.submodel s
                                 WHERE g.object_key='submodel:'||s.auth_uuid::text AND starts_with(s.submodel_identifier,:prefix)""",
                        prefix=self.prefix,
                    )
            conn.run(
                "DELETE FROM submodel WHERE starts_with(submodel_identifier, :prefix)",
                prefix=self.prefix,
            )
            conn.run(
                "DELETE FROM resource_revision WHERE kind='submodel' AND starts_with(identifier, :prefix)",
                prefix=self.prefix,
            )
        return {
            **ownership,
            "verified_submodels": len(self.confirmed),
            "verified_properties": len(self.confirmed) * self.properties,
        }
