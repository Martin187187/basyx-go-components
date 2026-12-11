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

"""Synthetic DPP metadata and scope-bound database profiles for the HTTP benchmark."""

import json

import dpp_single_product as single
from fixture import configure, has_inline_owner, service_environment, write_binding_keys
from identity import b64

METADATA = "https://admin-shell.io/idta/cds/dppMetadata/1"
METADATA_URN = "urn:samm:io.admin-shell.idta.dpp_meta:1.0.0#DppMetadata"
RELATIONSHIP_PROFILES = {"viewer", "overlap", "admin"}


def seed_dpp_grants(cluster, axis, engine, profiles, issuer, point=False):
    with cluster.connect(axis) as conn:
        for profile in sorted(
            (RELATIONSHIP_PROFILES | single.PARTIAL_GRANTS).intersection(profiles)
        ):
            if engine == "protected":
                conn.run(
                    """SELECT set_config('search_path',quote_ident(schema_name)||',pg_catalog',false)
                       FROM basyx_enforcement.relationship_scope WHERE scope_name=:scope""",
                    scope="dpp_" + profile,
                )
            # Each actor is independent in the legacy database, where grants are global.
            actor_key = "user:" + b64(issuer.encode()) + "." + b64(profile.encode())
            params = {"key": actor_key, "issuer": issuer, "actor": profile}
            target = (
                "SELECT 'repository:aas','repository',NULL::uuid,'admin'"
                if profile == "admin"
                else "SELECT 'aas:'||auth_uuid::text,'aas',auth_uuid,'viewer' FROM public.aas WHERE aas_id='urn:basyx:shell:00000003'"
            )
            if point:
                submodel = (
                    "SELECT 'repository:submodel','repository',NULL::uuid,'admin'"
                    if profile == "admin"
                    else "SELECT 'submodel:'||auth_uuid::text,'submodel',auth_uuid,'viewer' FROM public.submodel WHERE submodel_identifier='urn:basyx:metadata:00000003'"
                )
                if profile == "metadata":
                    target = submodel
                elif profile != "shell":
                    target += " UNION ALL " + submodel
            inserted = conn.run(
                f"""INSERT INTO rebac_grant(object_key,object_type,object_uuid,relation,
                       subject_type,subject_key,subject_issuer,subject_name,created_by)
                    SELECT target.*, 'user', :key, :issuer, :actor, 'lookup-benchmark'
                      FROM ({target}) target RETURNING id""",
                **params,
            )
            if len(inserted) != (
                2 if point and profile not in single.PARTIAL_GRANTS else 1
            ):
                raise RuntimeError(
                    f"BENCH-DPP-GRANT unexpected grant count for {profile}"
                )


def add_passports(conn, first, last, owner, reference_owner=("", "")):
    conn.run(
        f"""WITH fixture AS MATERIALIZED (
        SELECT n,lpad(n::text,8,'0') AS suffix,nextval('aas_id_seq') AS shell,
               nextval('submodel_id_seq') AS sm,nextval('aas_submodel_reference_id_seq') AS ref,
               nextval('submodel_element_id_seq') AS elem FROM generate_series(CAST(:first AS integer),CAST(:last AS integer)) n
    ), shells AS (
        INSERT INTO aas(id,aas_id,id_short) SELECT shell,'urn:basyx:shell:'||suffix,'Shell'||n FROM fixture
    ), shell_payloads AS (
        INSERT INTO aas_payload(aas_id) SELECT shell FROM fixture
    ), assets AS (
        INSERT INTO asset_information(asset_information_id,asset_kind,global_asset_id)
        SELECT shell,1,'urn:basyx:product:'||suffix FROM fixture
    ), models AS (
        INSERT INTO submodel(id,submodel_identifier,id_short) SELECT sm,'urn:basyx:metadata:'||suffix,'Metadata' FROM fixture
    ), model_payloads AS (
        INSERT INTO submodel_payload(submodel_id) SELECT sm FROM fixture
    ), refs AS (
        INSERT INTO aas_submodel_reference(id,aas_id,position,type) SELECT ref,shell,0,1 FROM fixture
    ), ref_keys AS (
        INSERT INTO aas_submodel_reference_key(reference_id,position,type,value{reference_owner[0]})
        SELECT ref,0,20,'urn:basyx:metadata:'||suffix{reference_owner[1]} FROM fixture
    ), semantics AS (
        INSERT INTO submodel_semantic_id_reference(id,type) SELECT sm,0 FROM fixture
    ), semantic_keys AS (
        INSERT INTO submodel_semantic_id_reference_key(reference_id,position,type,value)
        SELECT sm,0,11,CASE WHEN n%2=0 THEN CAST(:semantic AS text) ELSE CAST(:alternate AS text) END FROM fixture
        UNION ALL SELECT sm,1,11,'urn:basyx:unrelated' FROM fixture WHERE n=5
    ), names AS (
        SELECT *,CASE WHEN n=6 THEN 'OtherId' ELSE 'digitalProductPassportId' END AS label FROM fixture
    ), elements AS (
        INSERT INTO submodel_element(id,submodel_id,root_sme_id,position,id_short,model_type,idshort_path,depth)
        SELECT elem,sm,elem,0,label,11,label,0 FROM names
    ) INSERT INTO property_element(id,value_type,value_text{owner[0]})
        SELECT elem,24,'urn:basyx:dpp:'||CASE WHEN n=4 THEN '00000001' ELSE suffix END{owner[1]} FROM fixture""",
        first=first,
        last=last,
        semantic=METADATA,
        alternate=METADATA_URN,
    )


def add_siblings(conn, first, last, owner):
    conn.run(
        f"""WITH added AS (
        INSERT INTO submodel_element(submodel_id,id_short,position,model_type,idshort_path,depth)
        SELECT sm.id,'Sibling'||n,n,11,'Sibling'||n,0 FROM public.submodel sm
        CROSS JOIN generate_series(CAST(:first AS integer), CAST(:last AS integer)) n
        WHERE sm.submodel_identifier='urn:basyx:metadata:00000001' RETURNING id,submodel_id
    ) INSERT INTO property_element(id,value_type,value_text{owner[0]}) SELECT id,24,'unrelated'{owner[1]} FROM added""",
        first=first,
        last=last,
    )


def grow_dpp(
    cluster, axis, previous, size, point=False, extra_fields=0, specifications=0
):
    with cluster.connect(axis) as conn:
        # Only the disposable loader runs with this setting while FK statistics are cold.
        conn.run("SET enable_seqscan=off")
        has_owner = has_inline_owner(conn, "public.property_element")
        owners = (",policy_submodel_id", ",sm") if has_owner else ("", "")
        reference_owner = (
            (",policy_aas_id", ",shell")
            if has_inline_owner(conn, "public.aas_submodel_reference_key", "policy_aas_id")
            else ("", "")
        )
        sibling_owners = (
            (",policy_submodel_id", ",submodel_id") if has_owner else ("", "")
        )
        if axis == "width" and previous == 0:
            add_passports(conn, 1, 6, owners, reference_owner)
            if point:
                single.add_reference_payloads(conn, 1, 6)
        for start in range(previous + 1, size + 1, 5000):
            end = min(size, start + 4999)
            if axis == "width":
                add_siblings(conn, start, end, sibling_owners)
            else:
                add_passports(conn, start, end, owners, reference_owner)
                if point:
                    single.add_reference_payloads(conn, start, end)
        if point and previous == 0:
            single.add_target_headers(conn)
            single.target_extras(conn, extra_fields)
            single.add_specifications(conn, specifications)
        conn.run("ANALYZE")
        roots = 6 if axis == "width" else size
        props = roots + size if axis == "width" else roots
        if point:
            props += len(single.STRING_HEADERS) + 1 + extra_fields + specifications
        counts = conn.run("""SELECT (SELECT count(*) FROM aas),(SELECT count(*) FROM asset_information),
            (SELECT count(*) FROM submodel),(SELECT count(*) FROM submodel_element),(SELECT count(*) FROM property_element),
            (SELECT count(*) FROM aas_submodel_reference_key),(SELECT count(*) FROM submodel_semantic_id_reference_key)""")[
            0
        ]
        if list(counts) != [
            roots,
            roots,
            roots,
            props + int(bool(specifications)),
            props,
            roots,
            roots + 1,
        ]:
            raise RuntimeError(f"BENCH-DPP-FIXTURE unexpected stored counts: {counts}")
        return dict(
            zip(
                (
                    "shells",
                    "assets",
                    "submodels",
                    "elements",
                    "properties",
                    "links",
                    "semantic_keys",
                ),
                counts,
            )
        )


def create_dpp_logins(cluster, profiles, *, writer=False):
    roles = ["publisher", "controller", "reader"] + (["writer"] if writer else [])
    with cluster.connect("postgres") as conn:
        for profile in profiles:
            for name in roles:
                cluster.create_login(conn, f"dpp_{profile}_{name}")
    bindings = {f"dpp_{p}_reader": f"{p}-key" for p in profiles}
    if writer:
        bindings.update({f"dpp_{p}_writer": f"{p}-writer-key" for p in profiles})
    write_binding_keys(cluster, bindings)


def configure_dpp_scopes(cluster, axis, args, *, writer=False):
    scopes = []
    with cluster.connect(axis) as conn:
        for profile in args.profiles:
            scope = f"dpp_{profile}"
            publisher = scope + "_publisher"
            controller = scope + "_controller"
            conn.run(
                f"GRANT SELECT ON basyxsystem,abac_policy_versions,abac_policy_rules,abac_policy_events TO {publisher},{controller}"
            )
            conn.run(
                f"GRANT INSERT,UPDATE,DELETE ON abac_policy_versions,abac_policy_rules,abac_policy_events TO {publisher}"
            )
            conn.run(
                f"GRANT USAGE ON SEQUENCE abac_policy_versions_version_id_seq,abac_policy_rules_rule_id_seq,abac_policy_events_event_id_seq TO {publisher}"
            )
            scopes.append(
                {
                    "name": scope,
                    "controllers": [controller, publisher],
                    "startupPublisher": publisher,
                    "dppPolicyFile": str(cluster.work / (profile + ".json")),
                    "dppReaders": [scope + "_reader"],
                }
            )
    if writer:
        for item in scopes:
            item["dppWriters"] = [item["name"] + "_writer"]
    manifest = cluster.work / (axis + "-manifest.json")
    manifest.write_text(json.dumps({"scopes": scopes}))
    env = service_environment(cluster, axis)
    env.update(
        RLS_PV_ENABLED="true",
        RLS_PV_MIGRATION_PATH=str(manifest),
        RLS_PV_BINDING_KEYS_PATH=str(cluster.work / "binding-keys.json"),
    )
    configure(cluster, axis, args, env, "migration")
    with cluster.connect(axis) as conn:
        if conn.run("SELECT enforcement_state FROM public.basyxsystem") != [
            ["migrated"]
        ]:
            raise RuntimeError(
                "BENCH-DPP-MIGRATION configuration service did not complete conversion"
            )
        for scope in scopes:
            for login in [
                scope["controllers"][0],
                *scope["dppReaders"],
                *scope.get("dppWriters", []),
            ]:
                privileges = conn.run(
                    """SELECT bool_or(has_table_privilege(CAST(:login AS name),oid,'SELECT,INSERT,UPDATE,DELETE') OR
                   has_any_column_privilege(CAST(:login AS name),oid,'SELECT,INSERT,UPDATE')) FROM pg_class WHERE relnamespace='public'::regnamespace
                   AND relname IN ('aas','asset_information','submodel','submodel_element','property_element')""",
                    login=login,
                )
                if privileges != [[False]]:
                    raise RuntimeError(
                        f"BENCH-DPP-PRIVILEGES expected restricted login {login}"
                    )


def dpp_role_environment(cluster, axis, profile):
    scope = f"dpp_{profile}"
    return {
        "RLS_PV_ENABLED": "true",
        "ABAC_POLICY_SCOPE": scope,
        "POSTGRES_DSN": cluster.dsn(axis, scope + "_controller"),
        "RLS_PV_DPP_READER_DSN": cluster.dsn(axis, scope + "_reader"),
        "RLS_PV_DPP_READER_BINDING_KEY_FILE": str(cluster.work / (profile + "-key")),
    }
