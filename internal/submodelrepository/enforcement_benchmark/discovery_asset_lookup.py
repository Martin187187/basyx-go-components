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


import copy
import functools
import gzip
import json
from urllib.parse import urlencode

from identifier_benchmark import equals, measure_pages
from identity import b64
from run import Read, collect_plans, extract_plans, request, service
from shell_benchmark import arguments, read_rule, rows_examined, run

ROUTE = "/lookup/shellsByAssetLink"
FIELD = "$aasdesc#specificAssetIds[].externalSubjectId.keys[].value"
KEY = "specific_asset_id_external_subject_id_reference_key"
RELATIONS = (
    "aas_identifier",
    "aas_descriptor",
    "specific_asset_id",
    KEY,
    "specific_asset_id_payload",
    "descriptor_payload",
)


def ident(number):
    return f"urn:discovery:{number:010d}"


def link(name, value):
    return {"name": name, "value": value}


def seed(cluster, axis, size):
    roots, width = (size, 1) if axis == "roots" else (4, size)
    with cluster.connect(axis) as conn:
        conn.run(
            """INSERT INTO aas_identifier(id,aasid) SELECT n,'urn:discovery:'||lpad(n::text,10,'0')
                 FROM generate_series(1,CAST(:roots AS integer)) n""",
            roots=roots,
        )
        conn.run("INSERT INTO descriptor(id) SELECT id FROM aas_identifier")
        conn.run("""INSERT INTO aas_descriptor(descriptor_id,id,global_asset_id,created_at)
                 SELECT id,aasid,CASE WHEN id = 3 THEN 'shared' ELSE 'asset:'||id END,
                       '2026-01-01T00:00:00Z'::timestamptz + id * interval '1 minute' FROM aas_identifier""")
        conn.run("""INSERT INTO specific_asset_id(id,aasref,position,name,value)
                    SELECT id,id,0,'part','common' FROM aas_identifier""")
        conn.run(
            """INSERT INTO specific_asset_id(id,aasref,position,name,value)
                    VALUES (:badge,1,1,'badge','public'),(:global,1,2,'globalAssetId','shared'),(:rare,:roots,1,'mark','rare')""",
            roots=roots,
            badge=roots + 1,
            **{"global": roots + 2, "rare": roots + 3},
        )
        conn.run(
            """INSERT INTO specific_asset_id(id,aasref,position,name,value)
                    SELECT CAST(:roots AS bigint)+3+n,:roots,1+n,'extra',n::text
                    FROM generate_series(1,CAST(:width AS integer)-1) n""",
            roots=roots,
            width=width,
        )
        # One descriptor-owned decoy and two live Discovery-owned public key references.
        conn.run(
            """INSERT INTO specific_asset_id(id,descriptor_id,position,name,value)
                    VALUES (:decoy,2,0,'part','common')""",
            decoy=roots + width + 4,
        )
        ids = [3, roots + 1, roots + width + 4]
        conn.run(
            "INSERT INTO specific_asset_id_external_subject_id_reference(id,type) SELECT unnest(CAST(:ids AS bigint[])),0",
            ids=ids,
        )
        conn.run(
            f"INSERT INTO {KEY}(reference_id,position,type,value) SELECT unnest(CAST(:ids AS bigint[])),0,0,'PUBLIC_READABLE'",
            ids=ids,
        )
        conn.run("ANALYZE")
        counts = conn.run(
            "SELECT (SELECT count(*) FROM aas_identifier), (SELECT count(*) FROM specific_asset_id WHERE aasref=:roots)",
            roots=roots,
        )[0]
        if list(counts) != [roots, width + 1]:
            raise RuntimeError(f"DISCOVERY-BENCH-FIXTURE unexpected rows {counts}")
    return roots, width + 1


def lookup_page(
    links,
    ids,
    next_id=None,
    anchor=None,
    date=None,
    *,
    omit=False,
    encoded=False,
    limit=2,
):
    params = {"limit": limit}
    if anchor:
        params["cursor"] = b64(anchor.encode())
    if date:
        params["createdAfter"] = date
    metadata = {"cursor": b64(next_id.encode())} if next_id else {}
    result = {"paging_metadata": metadata}
    if ids or not omit:
        result["result"] = ids
    if encoded:
        params["assetIds"] = [b64(json.dumps(link).encode()) for link in links]
        return Read(
            "GET", "/lookup/shells?" + urlencode(params, doseq=True), None, result
        )
    return Read("POST", ROUTE + "?" + urlencode(params), links, result)


def relationship_controls(args, cluster, axis, issuer, rules, tail):
    page = functools.partial(lookup_page, encoded=args.representation == "encoded")
    # The minimal read-only process never loads a management credential.
    runtime = copy.copy(args)
    runtime.control_grants = "reader"
    token = issuer.token("scoped-viewer")
    dtr = args.service_executable == "digitaltwinregistryservice"
    grants = []
    with (
        cluster.connect(axis) as conn,
        service(
            runtime, cluster, axis, issuer, rules, "relation-" + axis, True
        ) as port,
    ):
        if args.engine == "protected":
            conn.run(
                "SELECT set_config('search_path',quote_ident(schema_name)||',pg_catalog',false) FROM basyx_enforcement.relationship_scope WHERE scope_name=:scope",
                scope=args.policy_scope,
            )
        uid = conn.run(
            "SELECT auth_uuid FROM public.aas_identifier WHERE aasid=:id", id=tail
        )[0][0]
        principal = "user:" + b64(issuer.url.encode()) + "." + b64(b"scoped-viewer")

        def verify(stage, permitted):
            read = page([link("part", "common")], [tail] if permitted else [], omit=dtr)
            status, raw, _, etag = read.send(port, token)
            if dtr:
                if status != 403:
                    raise RuntimeError(
                        f"DISCOVERY-BENCH-DTR-REB immutable ABAC-only profile returned {status}"
                    )
                return {"case": stage, "status": status}
            if status != 200 or json.loads(raw) != read.want or etag:
                raise RuntimeError(
                    f"DISCOVERY-BENCH-GRANT unexpected {stage}: {status} {raw[:180]!r}"
                )
            return {"case": stage, "status": status, "body": read.want}

        grants.append(verify("before", False))
        conn.run(
            """INSERT INTO rebac_grant(object_key,object_type,object_uuid,relation,subject_type,subject_key,subject_issuer,subject_name,created_by)
                    VALUES('asset_links:'||CAST(:uid AS text),'asset_links',CAST(:uid AS uuid),'viewer','user',:principal,:issuer,'scoped-viewer','fixture')""",
            uid=str(uid),
            principal=principal,
            issuer=issuer.url,
        )
        grants.append(verify("granted", True))
        if args.engine == "protected" and not dtr:
            collect_plans(cluster, axis, True, args.engine)
            try:
                # The tracing session must start after enabling auto_explain.
                with service(
                    runtime,
                    cluster,
                    axis,
                    issuer,
                    rules,
                    "relation-trace-" + axis,
                    True,
                ) as traced:
                    off = cluster.log.stat().st_size
                    page([link("part", "common")], [tail]).verified(traced, token)
                    plans = extract_plans(cluster.log, off)
                    if not any(
                        p.get("Session User") == "sm_protected"
                        and args.lookup_function in p.get("Query Text", "")
                        for p in plans
                    ):
                        raise RuntimeError(
                            "DISCOVERY-BENCH-TRACE missing scoped reader operation"
                        )
                    with gzip.open(
                        args.output / f"{axis}-scoped-grant.json.gz", "wt"
                    ) as audit:
                        json.dump(plans, audit)
                    counts = rows_examined(plans, RELATIONS)
                    if any(count > 320 for count in counts.values()):
                        raise RuntimeError(f"DISCOVERY-BENCH-GRANT-SCAN {counts}")
            finally:
                collect_plans(cluster, axis, False, args.engine)
        conn.run(
            "DELETE FROM rebac_grant WHERE object_type='asset_links' AND object_uuid=CAST(:uid AS uuid) AND subject_key=:principal",
            uid=str(uid),
            principal=principal,
        )
        grants.append(verify("revoked", False))
    return grants


def evidence(args, cluster, axis, issuer, roots, width):
    dtr = args.service_executable == "digitaltwinregistryservice"
    page = functools.partial(lookup_page, encoded=args.representation == "encoded")
    route = args.lookup_path
    actor = read_rule("public", route)
    actor["FORMULA"] = {"$and": [actor["FORMULA"], equals(FIELD, "PUBLIC_READABLE")]}
    rules = {"AllAccessPermissionRules": {"rules": [read_rule("reader", route), actor]}}
    a, b, c, d, tail = [ident(n) for n in (1, 2, 3, 4, roots)]
    common, rare, absent = (
        link("part", "common"),
        link("mark", "rare"),
        link("mark", "missing"),
    )
    cases = [
        ("first", "reader", page([common], [a, b], c)),
        (
            "next",
            "reader",
            page([common], [c, d], ident(5) if roots > 4 else None, anchor=c),
        ),
        ("rare-common", "reader", page([common, rare, common], [tail])),
        (
            "mixed-global-specific",
            "reader",
            page([common, link("globalAssetId", "shared")], [a, c]),
        ),
        ("outside-selection-anchor", "reader", page([rare], [tail], anchor=b)),
        ("absent", "reader", page([common, absent], [], omit=dtr)),
        ("subject", "public", page([common], [c] if dtr else [a, c])),
        (
            "discovery-global",
            "reader",
            page([link("globalAssetId", "shared")], [c] if dtr else [a, c]),
        ),
        (
            "missing-anchor",
            "reader",
            page([common], [], anchor="urn:missing", omit=dtr),
        ),
    ]
    if dtr:
        cases.append(
            (
                "date",
                "reader",
                page(
                    [common],
                    [c, d],
                    ident(5) if roots > 4 else None,
                    date="2026-01-01T00:03:00Z",
                ),
            )
        )
    limits = {name: 320 for name in RELATIONS}
    rows = measure_pages(
        args,
        cluster,
        axis,
        issuer,
        roots,
        width,
        cases,
        rules,
        route,
        args.lookup_function,
        RELATIONS,
        ("descriptor_payload", "specific_asset_id_payload"),
        plan_limits=limits,
        capture_wire_cache=True,
    )

    with service(
        args, cluster, axis, issuer, rules, "wire-controls-" + axis, False
    ) as port:
        token = issuer.token("reader")
        if args.representation == "encoded":
            decorated = {
                **common,
                "externalSubjectId": {
                    "type": "ExternalReference",
                    "keys": [
                        {"type": "GlobalReference", "value": "ignored-for-lookup"}
                    ],
                },
            }
            page([decorated], [a, b], c).verified(port, token)
            forbidden = request(port, token, "POST", ROUTE, [common])[0]
        else:
            url = lookup_page([common], [], encoded=True).path
            forbidden = request(port, token, "GET", url)[0]
        if forbidden != 403:
            raise RuntimeError(
                f"DISCOVERY-BENCH-ROUTE paired operation requires its own access rule, received {forbidden}"
            )
        take = 500
        page(
            [common],
            [ident(n) for n in range(1, min(roots, take) + 1)],
            ident(take + 1) if roots > take else None,
            limit=take,
        ).verified(port, token)
        page([], [], omit=dtr).verified(port, token)
        later = [c] if args.engine == "legacy" else []
        page([common], later, anchor=b, omit=dtr).verified(port, issuer.token("public"))
        page([common], [], anchor="urn:missing", omit=dtr).verified(
            port, issuer.token("public")
        )
        if args.representation == "encoded":
            invalid = "?assetIds=" + b64(
                json.dumps({"name": "part", "unexpected": 7}).encode()
            )
            status, *_ = request(port, token, "GET", route + invalid)
        else:
            status, *_ = request(
                port, token, "POST", route, [{"name": "part", "unexpected": 7}]
            )
        if status != 400:
            raise RuntimeError(
                f"DISCOVERY-BENCH-BODY expected invalid link status 400, saw {status}"
            )
        if dtr:
            status, *_ = request(
                port,
                token,
                "GET" if args.representation == "encoded" else "POST",
                route + "?createdAfter=malformed",
                None if args.representation == "encoded" else [common],
            )
            if status != 400:
                raise RuntimeError(
                    f"DISCOVERY-BENCH-DATE expected invalid date status 400, saw {status}"
                )
    observations = relationship_controls(args, cluster, axis, issuer, rules, tail)
    for row in rows:
        row["relationship_controls"] = observations
    return rows


if __name__ == "__main__":

    def configure(parser):
        parser.add_argument(
            "--representation", choices=("search", "encoded"), default="search"
        )
        parser.add_argument(
            "--component",
            choices=(
                "discoveryservice",
                "aasenvironmentservice",
                "digitaltwinregistryservice",
            ),
            default="discoveryservice",
        )

    opts = arguments(
        "discovery-asset-link",
        description="Verify and measure read-semantic Discovery lookup through ordinary HTTP.",
        configure=configure,
    )
    opts.policy_scope = "submodelrepositoryservice"
    opts.service_executable = opts.component
    opts.lookup_function = (
        "lookup_shells_by_asset_ids"
        if opts.representation == "encoded"
        else "lookup_shells_by_asset_link"
    )
    opts.lookup_path = "/lookup/shells" if opts.representation == "encoded" else ROUTE
    run(opts, __file__, seed, evidence, dependencies=("identifier_benchmark.py",))
