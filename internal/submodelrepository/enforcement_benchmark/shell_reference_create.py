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

import contextlib
import hashlib
import itertools
import json
import platform
import tempfile
from pathlib import Path
from unittest.mock import patch

import run
from fixture import Cluster, migrate, provision, provision_runtime
from identifier_benchmark import equals
from identity import Issuer, b64
from mutation import select_relationship_schema
from shell_benchmark import arguments, read_rule, seed_shells

ROUTE = "/shells"
SUBMODEL = "urn:ref:0"
ACTOR = "author"
PEER = "independent"


def key(kind, value):
    return {"type": kind, "value": value}


def reference(kind, *keys):
    return {"type": kind, "keys": list(keys)}


def references(width, shape):
    if shape == "many-keys":
        return [
            {
                "type": "ExternalReference",
                "keys": [key("GlobalReference", f"urn:ref:{i}") for i in range(width)],
            }
        ]
    refs = [
        reference("ModelReference", key("Submodel", f"urn:ref:{i}"))
        for i in range(width)
    ]
    if width > 3:
        refs[-1] = refs[0]
        refs[width // 2] = {
            **reference(
                "ExternalReference",
                key("GlobalReference", "urn:prefix"),
                key("GlobalReference", "urn:missing"),
            ),
            "referredSemanticId": reference(
                "ExternalReference", key("GlobalReference", "urn:semantic")
            ),
        }
    return refs


def rules(profile):
    author = read_rule(ACTOR, ROUTE)
    author["ACL"]["RIGHTS"] = ["CREATE"]
    author["FILTER"] = {"FRAGMENT": "$aas#idShort", "CONDITION": {"$boolean": False}}
    if profile != "claim":
        author["FORMULA"] = {
            "$and": [author["FORMULA"], equals("$aas#idShort", "Allowed")]
        }
    policies = [author]
    if profile == "many":
        for i in range(999):
            other = read_rule(f"peer-{i}", ROUTE)
            other["ACL"]["RIGHTS"] = ["CREATE"]
            policies.append(other)
    return {"AllAccessPermissionRules": {"rules": policies}}


def subject(issuer, actor):
    return "user:" + b64(issuer.encode()) + "." + b64(actor.encode())


def seed_roots(cluster, axis, roots):
    with cluster.connect(axis) as conn:
        seed_shells(conn, roots)
        conn.run(
            "SELECT setval(pg_get_serial_sequence('aas','id'), (SELECT max(id) FROM aas))"
        )
        conn.run("ANALYZE public.aas")
        s = conn.run(
            "INSERT INTO public.submodel(submodel_identifier,id_short) VALUES(:id,'Original') RETURNING id",
            id=SUBMODEL,
        )[0][0]
        conn.run("INSERT INTO public.submodel_payload(submodel_id) VALUES (:s)", s=s)
        r = conn.run(
            "INSERT INTO public.aas_submodel_reference(aas_id,position,type) VALUES(1,0,1) RETURNING id"
        )[0][0]
        conn.run(
            "INSERT INTO public.aas_submodel_reference_key(reference_id,position,type,value) VALUES(:r,0,20,:target)",
            r=r,
            target=SUBMODEL,
        )
        conn.run(
            "INSERT INTO public.aas_submodel_reference_payload(reference_id,parent_reference_payload) VALUES(:r,CAST(:ref AS jsonb))",
            r=r,
            ref=run.json_bytes(
                reference("ModelReference", key("Submodel", SUBMODEL))
            ).decode(),
        )


def verify_runtime_roles(cluster, axis):
    with cluster.connect(axis) as conn:
        for actor in ("sm_runtime", "sm_protected", "sm_protected_writer"):
            raw = conn.run(
                """SELECT count(*) FROM unnest(CAST(:tables AS text[])) t WHERE
                    has_any_column_privilege(:actor,'public.'||t,'SELECT,INSERT,UPDATE,REFERENCES')""",
                actor=actor,
                tables=[
                    "aas",
                    "aas_payload",
                    "asset_information",
                    "aas_submodel_reference",
                    "aas_submodel_reference_key",
                    "aas_submodel_reference_payload",
                ],
            )[0][0]
            direct, fixed = conn.run(
                """SELECT has_function_privilege(:actor,'basyx_enforcement.insert_shell_reference_batch(bigint,integer,jsonb)','EXECUTE'),
                has_function_privilege(:actor,'basyx_enforcement.create_shell(text)','EXECUTE')""",
                actor=actor,
            )[0]
            if raw or direct or fixed != (actor == "sm_protected_writer"):
                raise RuntimeError(
                    f"BENCH-CREATESHELL-PRIVILEGE unexpected grants for {actor}"
                )


def seed_access(cluster, axis, protected, issuer):
    with cluster.connect(axis) as conn:
        select_relationship_schema(conn, protected)
        sm = conn.run(
            "SELECT auth_uuid FROM public.submodel WHERE submodel_identifier=:id",
            id=SUBMODEL,
        )[0][0]
        aas = conn.run("SELECT auth_uuid FROM public.aas ORDER BY id LIMIT 1")[0][0]
        conn.run(
            """INSERT INTO rebac_grant(object_key,object_type,object_uuid,relation,subject_type,subject_key,subject_issuer,subject_name,created_by)
                VALUES('submodel:'||CAST(:s AS text),'submodel',CAST(:s AS uuid),'owner','user',:principal,:iss,'target-owner','fixture')""",
            s=str(sm),
            principal=subject(issuer, "target-owner"),
            iss=issuer,
        )
        conn.run(
            """INSERT INTO rebac_submodel_link(submodel_uuid,aas_uuid,approved_by)
                VALUES(CAST(:s AS uuid),CAST(:a AS uuid),'target-owner')""",
            s=str(sm),
            a=str(aas),
        )
        return str(sm)


def target_access(cluster, axis, protected, sm):
    def records(conn):
        return [
            conn.run(
                "SELECT to_jsonb(g) FROM rebac_grant g WHERE object_uuid=CAST(:u AS uuid) ORDER BY object_key,subject_key",
                u=sm,
            ),
            conn.run(
                "SELECT to_jsonb(l) FROM rebac_submodel_link l WHERE submodel_uuid=CAST(:u AS uuid) ORDER BY aas_uuid",
                u=sm,
            ),
        ]

    with cluster.connect(axis) as conn:
        select_relationship_schema(conn, protected)
        snapshot = [records(conn)]
        if protected:
            select_relationship_schema(conn, True, PEER)
            snapshot.append(records(conn))
        return snapshot


@contextlib.contextmanager
def data_service(args, cluster, axis, issuer, policies, label):
    # ReBAC authentication is enabled on the two data processes without the separate administrative credential.
    environment = run.service_environment

    def profile(c, d):
        return {
            **environment(c, d),
            "REBAC_ENABLED": "true",
            "REBAC_ADMINISTRATORS": issuer.url + "|manager",
            "GENERAL_AASREGISTRYINTEGRATION": "false",
            "GENERAL_SUBMODELREGISTRYINTEGRATION": "false",
            "GENERAL_DISCOVERYINTEGRATION": "false",
            "BASYX_HISTORY_MODE": "off",
        }

    with (
        patch.object(run, "service_environment", profile),
        run.service(args, cluster, axis, issuer, policies, label, False) as port,
    ):
        yield port


class Create:
    def __init__(self, width, shape, prefix, timeout):
        self.refs = references(width, shape)
        self.nkeys = sum(len(ref["keys"]) for ref in self.refs)
        self.prefix = "urn:created-shell:" + prefix + ":"
        self.ids = itertools.count()
        self.timeout = timeout
        self.responses = {}

    def document(self, suffix, short, refs):
        # The content creator is client-supplied business metadata. Authorization ownership is verified separately.
        return {
            "id": self.prefix + str(suffix),
            "idShort": short,
            "modelType": "AssetAdministrationShell",
            "administration": {
                "creator": reference(
                    "ExternalReference", key("GlobalReference", "urn:fixture:origin")
                )
            },
            "assetInformation": {
                "assetKind": "Instance",
                "globalAssetId": "urn:asset:reference-bench",
            },
            "submodels": refs,
        }

    def verified(self, port, token):
        suffix = next(self.ids)
        doc = self.document(suffix, "Allowed", self.refs)
        status, body, elapsed, etag = run.request(
            port, token, "POST", ROUTE, doc, timeout=self.timeout
        )
        if status != 201 or not etag or json.loads(body) != doc:
            raise RuntimeError(
                f"BENCH-CREATESHELL-HTTP {doc['id']} received {status}: {body[:500]!r}"
            )
        self.responses[doc["id"]] = (etag, hashlib.sha256(body).hexdigest(), len(body))
        return elapsed

    def stored(self, conn, protected, issuer):
        records = []
        refs = run.json_bytes(self.refs).decode()
        for identifier, (tag, digest, size) in sorted(self.responses.items()):
            select_relationship_schema(conn, protected)
            shell, uid, revision = conn.run(
                """SELECT a.id,a.auth_uuid::text,v.revision FROM public.aas a
                JOIN public.resource_revision v ON v.identifier=a.aas_id AND v.kind='aas' WHERE a.aas_id=:id""",
                id=identifier,
            )[0]
            key_digest = hashlib.sha256(("aas:" + identifier).encode()).hexdigest()[:8]
            if tag != f'"{revision}-{key_digest}"':
                raise RuntimeError(
                    "BENCH-CREATESHELL-ETAG stored revision and HTTP validator differ"
                )
            refcount, keys = self.stored_references(conn, shell, refs, protected)
            verify_created_owner(conn, uid, issuer, protected)
            records.append(
                {
                    "identifier": identifier,
                    "etag": tag,
                    "http_sha256": digest,
                    "http_bytes": size,
                    "heads": refcount,
                    "keys": keys,
                    "owner_and_revision": 1,
                }
            )
        return records

    def stored_references(self, conn, shell, refs, protected):
        stored, refcount = conn.run(
            """SELECT jsonb_agg(p.parent_reference_payload ORDER BY r.position)=CAST(:refs AS jsonb),count(*)
            FROM public.aas_submodel_reference r JOIN public.aas_submodel_reference_payload p
            ON p.reference_id=r.id WHERE r.aas_id=:owner""",
            refs=refs,
            owner=shell,
        )[0]
        if not stored or refcount != len(self.refs):
            raise RuntimeError(
                "BENCH-CREATESHELL-PAYLOAD stored reference order or full metadata differs"
            )
        owner_check = "k.policy_aas_id=r.aas_id" if protected else "true"
        keys, diff = conn.run(
            f"""WITH desired AS MATERIALIZED (
            SELECT CAST(i.ordinal-1 AS integer) head, CAST(j.ordinal-1 AS integer) pos,
                CASE i.item->>'type' WHEN 'ExternalReference' THEN 0 WHEN 'ModelReference' THEN 1 END ht,
                CASE j.item->>'type' WHEN 'GlobalReference' THEN 11 WHEN 'Submodel' THEN 20 END kt,j.item->>'value' val,true owner_ok
            FROM jsonb_array_elements(CAST(:refs AS jsonb)) WITH ORDINALITY i(item, ordinal)
            CROSS JOIN LATERAL jsonb_array_elements(i.item->'keys') WITH ORDINALITY j(item,ordinal)
        ), actual AS MATERIALIZED (
            SELECT r.position,k.position AS pos,r.type,k.type AS kt,k.value,{owner_check} AS owner_ok
            FROM public.aas_submodel_reference r JOIN public.aas_submodel_reference_key k ON k.reference_id=r.id
            WHERE r.aas_id=:owner)
        SELECT (SELECT count(*) FROM actual),(SELECT count(*) FROM (SELECT * FROM desired EXCEPT ALL SELECT * FROM actual) missing)""",
            refs=refs,
            owner=shell,
        )[0]
        if keys != self.nkeys or diff:
            raise RuntimeError(
                f"BENCH-CREATESHELL-KEYS expected {self.nkeys}, got {keys}, missing/mismatched {diff}"
            )
        return refcount, keys


def verify_created_owner(conn, uid, issuer, protected):
    owner_key = "aas:" + uid
    grants = conn.run(
        """SELECT object_key,object_type,object_uuid::text,relation,subject_type,subject_key,subject_issuer,subject_name
        FROM rebac_grant WHERE object_key=:key OR (object_type='aas' AND object_uuid=CAST(:uid AS uuid))""",
        key=owner_key,
        uid=uid,
    )
    v = conn.run(
        "SELECT revision FROM rebac_object_revision WHERE object_key=:key",
        key=owner_key,
    )
    if grants != [
        [
            owner_key,
            "aas",
            uid,
            "owner",
            "user",
            subject(issuer, ACTOR),
            issuer,
            ACTOR,
        ]
    ] or v != [[1]]:
        raise RuntimeError(
            "BENCH-CREATESHELL-OWNER canonical resource grant or first relationship revision differs"
        )
    if protected:
        select_relationship_schema(conn, True, PEER)
        peer = conn.run(
            """SELECT EXISTS(SELECT FROM rebac_grant WHERE object_key=:key OR object_uuid=CAST(:uid AS uuid))
            OR EXISTS(SELECT FROM rebac_object_revision WHERE object_key=:key)""",
            key=owner_key,
            uid=uid,
        )[0][0]
        if peer:
            raise RuntimeError(
                "BENCH-CREATESHELL-SCOPE grant/revision appeared in the independent scope"
            )


def measure(args, cluster, axis, issuer, roots, width, sm):
    protected = args.engine == "protected"
    before = target_access(cluster, axis, protected, sm)
    if not (len(before[0][0]) == len(before[0][1]) == 1) or (
        protected and any(before[1])
    ):
        raise RuntimeError(
            "BENCH-CREATESHELL-SEED incorrect initial target relationships"
        )
    rows = []
    total_created = 0
    for profile in args.profile:
        policies = rules(profile)
        run.prepare_read_companion(
            args, cluster, axis, issuer, policies, axis + "-" + profile, False
        )
        token = issuer.token(ACTOR)
        with data_service(
            args, cluster, axis, issuer, policies, axis + "-" + profile
        ) as port:
            for clients in args.concurrency:
                op = Create(width, args.shape, f"{profile}-{clients}", args.timeout)
                denied = op.document("denied", "Other", [])
                if (
                    run.request(port, issuer.token("ungranted"), "POST", ROUTE, denied)[
                        0
                    ]
                    != 403
                ):
                    raise RuntimeError("BENCH-CREATESHELL-DENIED missing access denial")
                if (
                    profile != "claim"
                    and run.request(port, token, "POST", ROUTE, denied)[0] != 403
                ):
                    raise RuntimeError(
                        "BENCH-CREATESHELL-FORMULA unauthorized root accepted"
                    )
                measured = run.timings(
                    port, token, op, clients, args.samples, args.warmups
                )
                duplicate = op.document(0, "Other", [])
                if run.request(port, token, "POST", ROUTE, duplicate)[0] != 409:
                    raise RuntimeError(
                        "BENCH-CREATESHELL-DUPLICATE missing readable duplicate conflict"
                    )
                with cluster.connect(axis) as conn:
                    records = op.stored(conn, protected, issuer.url)
                    total_created += len(records)
                    if conn.run("SELECT count(*) FROM public.submodel") != [
                        [1]
                    ] or conn.run("SELECT count(*) FROM public.aas") != [
                        [roots + total_created]
                    ]:
                        raise RuntimeError(
                            "BENCH-CREATESHELL-ATOMIC unexpected physical resource count"
                        )
                if (
                    len(records) != args.samples + clients * args.warmups
                    or target_access(cluster, axis, protected, sm) != before
                ):
                    raise RuntimeError("BENCH-CREATESHELL-TARGET target state changed")
                rows.append(
                    dict(
                        axis=axis,
                        roots=roots,
                        proposed_heads=len(op.refs),
                        proposed_keys=op.nkeys,
                        request_bytes=len(
                            run.json_bytes(op.document(0, "Allowed", op.refs))
                        ),
                        committed=records,
                        original_target_grants=1,
                        original_target_links=1,
                        scope_isolation_checked=protected,
                        shape=args.shape,
                        policy=profile,
                        warmups=args.warmups,
                        timeout_seconds=args.timeout,
                        **measured,
                    )
                )
    return rows


def configure(parser):
    parser.set_defaults(
        samples=1, size=1001, axis=["width"], concurrency=[1], profile=["field"]
    )
    parser.add_argument("--warmups", type=int, default=0, choices=range(3))
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument(
        "--shape", choices=("many-heads", "many-keys"), default="many-heads"
    )
    parser.add_argument(
        "--service",
        choices=("aasenvironmentservice", "aasrepositoryservice"),
        default="aasenvironmentservice",
    )


def main():
    args = arguments(
        "create",
        profiles=("claim", "field", "many"),
        configure=configure,
        description="Measure signed Shell POSTs by existing catalog size and submitted head/key count.",
    )
    args.service_executable, args.policy_scope = (
        args.service,
        "submodelrepositoryservice",
    )
    args.output.mkdir(parents=True, exist_ok=False)
    report = {
        "engine": args.engine,
        "revision": args.revision,
        "rows": [],
        "complete": False,
        "platform": platform.platform(),
        "harness": run.archive_harness(args.output),
        "schema_sha256": run.file_hash(args.source / "database/base.sql"),
        "bin_sha256": {
            n: run.file_hash(args.bin_dir / n)
            for n in {
                args.service,
                "submodelrepositoryservice",
                "basyxconfigurationservice",
            }
        },
    }
    with (
        tempfile.TemporaryDirectory(prefix="shell-reference-create-") as tmp,
        Issuer().running() as issuer,
        Cluster(Path(tmp), args.postgres_bin).running() as cluster,
    ):
        protected = args.engine == "protected"
        report.update(cluster.environment)
        if protected:
            provision_runtime(cluster, True, True, False, False, True)
            with cluster.connect("postgres") as conn:
                cluster.create_login(conn, "shell_create_peer")
        for axis in args.axis:
            provision(cluster, axis, args)
            roots, width = (args.size, 1) if axis == "roots" else (4, args.size)
            seed_roots(cluster, axis, roots)
            if protected:
                migrate(
                    cluster,
                    axis,
                    args,
                    issuer.url,
                    additional_scopes=[{"name": PEER, "logins": ["shell_create_peer"]}],
                )
            if protected:
                verify_runtime_roles(cluster, axis)
            sm = seed_access(cluster, axis, protected, issuer.url)
            report["rows"].extend(
                measure(args, cluster, axis, issuer, roots, width, sm)
            )
    report["complete"] = True
    run.write_json(args.output / "results.json", report)


if __name__ == "__main__":
    main()
