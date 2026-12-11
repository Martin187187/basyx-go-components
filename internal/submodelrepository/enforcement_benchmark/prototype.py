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

"""Fixture adapter for the experimental fixed-policy PostgreSQL read profile."""

from fixture import provision


def prepare_databases(cluster, args):
    provision(cluster, "width", args)
    with cluster.connect("width") as conn:
        if not conn.run("SELECT to_regclass('basyx_rls.resource') IS NOT NULL")[0][0]:
            fixture = args.source / "examples/BaSyxRLSPVExample/fixture.sql"
            conn.run(fixture.read_text())
            conn.run(
                "DELETE FROM public.submodel WHERE submodel_identifier = 'urn:example:rls:technical-data'"
            )
    with cluster.connect("postgres") as conn:
        conn.run("CREATE DATABASE roots TEMPLATE width")


def provision_logins(cluster):
    with cluster.connect("postgres") as conn:
        for role in ("reader", "broker"):
            cluster.create_login(conn, f"bench_{role}")


def register(cluster, axis, issuer):
    with cluster.connect(axis) as conn:
        for role in ("reader", "broker"):
            conn.run(f"GRANT basyx_rls_pv_{role} TO bench_{role}")
        conn.run(
            """
            INSERT INTO basyx_rls.principal (issuer, subject, tenant_id, clearance, is_maintainer, plants)
            VALUES (:issuer, 'visible', 't1', 1, true, ARRAY['p1']),
                   (:issuer, 'masked', 't1', 0, true, ARRAY['p1'])
            ON CONFLICT DO NOTHING
        """,
            issuer=issuer.url,
        )
        conn.run("""
            INSERT INTO basyx_rls.resource (submodel_id, tenant_id, plant, classification, value_classification)
            SELECT sm.id, 't1', 'p1', 0, 0 FROM submodel sm
            WHERE NOT EXISTS (SELECT 1 FROM basyx_rls.resource r WHERE r.submodel_id = sm.id AND r.sme_id IS NULL)
        """)
        conn.run("""
            INSERT INTO basyx_rls.resource
                (submodel_id, sme_id, parent_auth_id, tenant_id, plant, classification, value_classification)
            SELECT e.submodel_id, e.id, r.auth_id, 't1', 'p1', 0, 1 FROM submodel_element e
            JOIN basyx_rls.resource r ON r.submodel_id = e.submodel_id AND r.sme_id IS NULL
            WHERE NOT EXISTS (SELECT 1 FROM basyx_rls.resource registered WHERE registered.sme_id = e.id)
        """)
        conn.run("ANALYZE basyx_rls.resource")
        conn.run("ANALYZE basyx_rls.principal")


def service_settings(cluster, axis, issuer):
    return {
        "RLS_PV_ENABLED": "true",
        "RLS_PV_ISSUER": issuer.url,
        "RLS_PV_AUDIENCE": issuer.audience,
        "RLS_PV_READER_DSN": cluster.dsn(axis, "bench_reader"),
        "RLS_PV_BROKER_DSN": cluster.dsn(axis, "bench_broker"),
    }
