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
import json
from functools import partial

from identifier_benchmark import equals, identifier_page, measure_pages
from shell_benchmark import arguments, read_rule, run

ROUTE = "/query/shell-descriptors"
TARGET = "urn:registry:target"
RELATIONS = ("aas_descriptor", "descriptor", "descriptor_payload", "submodel_descriptor", "aas_descriptor_endpoint")
page = partial(identifier_page, ROUTE, "$aasdesc")
SUBJECT = "specific_asset_id_external_subject_id_reference"
SUBJECT_FIELD = "$aasdesc#specificAssetIds[].externalSubjectId.keys[].value"
SUBJECT_IDS = [f"urn:registry:{letter}" for letter in "ABCD"]
COMMON, RARE, MISSING = ("urn:subject:" + name for name in ("common", "rare", "absent"))


def seed(cluster, axis, size):
    roots, children = (size, 1) if axis == "roots" else (4, size)
    with cluster.connect(axis) as conn:
        conn.run(
            "INSERT INTO descriptor(id) SELECT generate_series(1,CAST(:total AS integer))",
            total=roots + children,
        )
        conn.run(
            """INSERT INTO aas_descriptor(descriptor_id,id,id_short,global_asset_id)
            SELECT n, CASE WHEN n=:roots THEN CAST(:target AS text) ELSE 'urn:other:'||n END,
              CASE WHEN n=:roots THEN 'Target' ELSE 'Other' END,'urn:asset:'||n
              FROM generate_series(1,CAST(:roots AS integer)) n""",
            roots=roots, target=TARGET,
        )
        conn.run("SET enable_seqscan=off")
        conn.run(
            """INSERT INTO submodel_descriptor(descriptor_id,aas_descriptor_id,position,id,id_short)
            SELECT CAST(:roots AS bigint)+n,:roots,n-1,'urn:embedded:'||n,'Member'
              FROM generate_series(1,CAST(:children AS integer)) n""",
            roots=roots, children=children,
        )
        conn.run("RESET enable_seqscan")
        conn.run(
            """INSERT INTO descriptor_payload(descriptor_id,description_payload,displayname_payload,administrative_information_payload)
            SELECT id,'[]','[]','{}' FROM descriptor"""
        )
        conn.run("ANALYZE")
        counts = conn.run(
            """SELECT (SELECT count(*) FROM aas_descriptor),
            (SELECT count(*) FROM submodel_descriptor WHERE aas_descriptor_id=:owner)""",
            owner=roots,
        )[0]
        if list(counts) != [roots, children]:
            raise RuntimeError(f"BENCH-AASDESC-FIXTURE unexpected catalog/child counts {counts}")
    return roots, children


def evidence(args, cluster, axis, issuer, roots, width):
    ids = sorted([TARGET, *(f"urn:other:{i}" for i in range(roots - 3, roots))])
    picked = read_rule("selected", ROUTE)
    picked["FORMULA"] = {"$and": [picked["FORMULA"], equals("$aasdesc#globalAssetId", f"urn:asset:{roots}")]}
    masked = read_rule("masked", ROUTE)
    masked["FILTER"] = {"FRAGMENT": "$aasdesc#idShort", "CONDITION": {"$boolean": False}}
    rules = {"AllAccessPermissionRules": {"rules": [read_rule("reader", ROUTE), picked, masked]}}
    cases = [
        ("first", "reader", page(ids, ids[:2], next_cursor=ids[2])),
        ("next", "reader", page(ids, ids[2:], cursor=ids[2])),
        ("external", "reader", page(ids[3:], ids[3:], cursor=ids[1])),
        ("idShort", "reader", page(ids, [TARGET], name="Target")),
        ("global-asset-policy", "selected", page(ids, [TARGET])),
        ("masked-identifier", "masked", page(ids, ids[:2], next_cursor=ids[2])),
        ("masked-idShort", "masked", page(ids, [], name="Target")),
    ]
    return measure_pages(
        args, cluster, axis, issuer, roots, width, cases, rules, ROUTE,
        "query_shell_descriptor_ids", RELATIONS,
        ("descriptor_payload", "submodel_descriptor", "aas_descriptor_endpoint"),
    )


def subject_dimensions(axis, size, layout):
    if axis == "roots":
        return size, 1, 2
    return 4, size if layout == "assets" else 1, size


def seed_subjects(cluster, axis, size, *, layout):
    roots, target_assets, target_keys = subject_dimensions(axis, size, layout)
    total_assets = roots - 1 + target_assets
    total_keys = roots - 1 + target_keys
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        conn.run(
            "INSERT INTO descriptor(id) SELECT generate_series(1,CAST(:roots AS integer))",
            roots=roots,
        )
        conn.run(
            """INSERT INTO aas_descriptor(descriptor_id,id,id_short)
                SELECT n, CASE WHEN n > :roots-4 THEN 'urn:registry:'||chr(68+n-:roots)
                         ELSE 'urn:other:'||n END,'Descriptor'||n
                FROM generate_series(1,CAST(:roots AS integer)) n""",
            roots=roots,
        )
        conn.run(
            """INSERT INTO specific_asset_id(id,descriptor_id,position,name,value)
                SELECT n,least(n,:roots),greatest(n-:roots,0),'part',:rare
                FROM generate_series(1,CAST(:total AS integer)) n""",
            roots=roots,
            total=total_assets,
            rare=RARE,
        )
        conn.run(f"INSERT INTO {SUBJECT}(id,type) SELECT id,0 FROM specific_asset_id")
        conn.run(
            f"""INSERT INTO {SUBJECT}_key(reference_id,position,type,value)
                SELECT least(n,:assets),greatest(n-:assets,0),11,
                    CASE WHEN n=:keys THEN :rare WHEN n=:roots-2 THEN 'urn:subject:other'
                         ELSE :common END FROM generate_series(1,CAST(:keys AS integer)) n""",
            assets=total_assets,
            roots=roots,
            keys=total_keys,
            common=COMMON,
            rare=RARE,
        )
        conn.run("RESET enable_seqscan")
        conn.run("ANALYZE")
        counts = conn.run(
            f"""SELECT (SELECT count(*) FROM aas_descriptor), (SELECT count(*) FROM specific_asset_id),
                 (SELECT count(*) FROM {SUBJECT}_key),
                 (SELECT count(*) FROM specific_asset_id WHERE descriptor_id=:roots),
                 (SELECT count(*) FROM {SUBJECT}_key k JOIN specific_asset_id a
                    ON a.id=k.reference_id WHERE a.descriptor_id=:roots)""",
            roots=roots,
        )[0]
        if list(counts) != [
            roots,
            total_assets,
            total_keys,
            target_assets,
            target_keys,
        ]:
            raise RuntimeError(
                f"BENCH-AASDESC-SUBJECT mismatched seeded counts {counts}"
            )
    return roots, target_keys


def subject_evidence(args, cluster, axis, issuer, roots, width):
    rules = []
    for actor, wanted in (("common", COMMON), ("rare", RARE), ("absent", MISSING)):
        rule = read_rule(actor, ROUTE)
        rule["FORMULA"] = {"$and": [rule["FORMULA"], equals(SUBJECT_FIELD, wanted)]}
        rules.append(rule)
    a, b, c, d = SUBJECT_IDS
    hidden_anchor = [c, d] if args.engine == "legacy" else []
    cases = [
        ("rare-late", "rare", page(SUBJECT_IDS, [d])),
        ("common", "common", page(SUBJECT_IDS, [a, c], next_cursor=d)),
        ("common-next", "common", page(SUBJECT_IDS, [d], cursor=d)),
        ("common-absent-on-owner", "common", page([b], [])),
        ("absent", "absent", page(SUBJECT_IDS, [])),
        ("readable-external-cursor", "common", page([c, d], [c, d], cursor=a)),
        ("unreadable-cursor", "common", page([c, d], hidden_anchor, cursor=b)),
        ("absent-cursor", "common", page([c, d], [], cursor=b + "-missing")),
    ]
    if args.peer_skew:
        cases = [
            ("absent-on-wide-target", "common", page([b], [])),
            ("present-on-wide-peer", "common", page([c], [c])),
            ("rare-on-wide-target", "rare", page([b], [b])),
            ("mixed-two-wide-owners", "common", page([b, c], [c])),
            ("readable-external-cursor", "common", page([b, d], [d], cursor=a)),
            ("unreadable-wide-cursor", "common", page([c, d], hidden_anchor, cursor=b)),
            ("absent-cursor", "common", page([c, d], [], cursor=b + "-missing")),
        ]
    relations = (*RELATIONS, "specific_asset_id", SUBJECT, SUBJECT + "_key")
    _, owner_assets, owner_keys = subject_dimensions(
        axis, args.size, args.external_subject
    )
    rows = measure_pages(
        args,
        cluster,
        axis,
        issuer,
        roots,
        width,
        cases,
        {"AllAccessPermissionRules": {"rules": rules}},
        ROUTE,
        "query_shell_descriptor_ids",
        relations,
        ("descriptor_payload", "submodel_descriptor", "aas_descriptor_endpoint"),
        plan_limits={
            name: len(SUBJECT_IDS) * (roots + 2 * width)
            for name in ("specific_asset_id", SUBJECT, SUBJECT + "_key")
        },
    )
    trace_stats = {
        label: subject_trace(args.output / f"{axis}-{label}.json.gz")
        for label, _, _ in cases
    }
    for row in rows:
        row.update(
            geometry="catalog" if axis == "roots" else args.external_subject,
            target_specific_assets=owner_assets,
            target_external_keys=owner_keys,
            total_specific_assets=roots - 1 + owner_assets,
            total_external_keys=roots - 1 + owner_keys,
            approved_cursor_difference=row["case"]
            in ("unreadable-cursor", "unreadable-wide-cursor"),
            trace=trace_stats[row["case"]],
        )
        if args.peer_skew:
            row.update(
                geometry=args.external_subject + "-dense-peer",
                peer_specific_assets=owner_assets,
                peer_external_keys=owner_keys,
                total_specific_assets=2 + 2 * owner_assets,
                total_external_keys=2 + 2 * owner_keys,
                interleaved_asset_ids=args.interleave_assets,
            )
    return rows


def configure(parser):
    parser.add_argument(
        "--external-subject",
        choices=("keys", "assets"),
        help="Measure the positive external-subject policy. The width axis grows keys on one asset or separate assets on one descriptor.",
    )
    parser.add_argument(
        "--peer-skew",
        action="store_true",
        help="On the width axis, seed two wide descriptors. The common value occurs on every key of the peer and none of the target's keys.",
    )
    parser.add_argument(
        "--interleave-assets",
        action="store_true",
        help="Alternate the two wide owners' asset IDs in the dense-peer fixture.",
    )


def seed_peer_skew(cluster, axis, size, *, layout, interleave_assets=False):
    assets = size if layout == "assets" else 1
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        conn.run("INSERT INTO descriptor(id) SELECT generate_series(1,4)")
        offset = 0
        for owner, identifier in enumerate(SUBJECT_IDS, 1):
            conn.run(
                "INSERT INTO aas_descriptor(descriptor_id,id,id_short) VALUES (:owner,:id,'Descriptor')",
                owner=owner,
                id=identifier,
            )
            wide = owner in (2, 3)
            asset_count, key_count = (assets, size) if wide else (1, 1)
            stride = 2 if wide and interleave_assets else 1
            first = owner if stride == 2 else offset + 1
            conn.run(
                """INSERT INTO specific_asset_id(id,descriptor_id,position,name,value)
                   SELECT :first+:stride*(n-1),:owner,n-1,'part',:rare FROM generate_series(1,CAST(:total AS integer)) n""",
                first=first,
                stride=stride,
                owner=owner,
                total=asset_count,
                rare=RARE,
            )
            conn.run(
                f"INSERT INTO {SUBJECT}(id,type) SELECT id,0 FROM specific_asset_id WHERE descriptor_id=:owner",
                owner=owner,
            )
            conn.run(
                f"""INSERT INTO {SUBJECT}_key(reference_id,position,type,value)
                    SELECT :first+:stride*(least(n,:assets)-1),greatest(n-:assets,0),11,
                        CASE WHEN :owner=2 AND n=:keys THEN :rare WHEN :owner=2 THEN 'urn:subject:target-only'
                             ELSE :common END FROM generate_series(1,CAST(:keys AS integer)) n""",
                first=first,
                stride=stride,
                owner=owner,
                assets=asset_count,
                keys=key_count,
                common=COMMON,
                rare=RARE,
            )
            offset += asset_count
        conn.run("RESET enable_seqscan")
        conn.run("ANALYZE")
        counts = conn.run(
            f"""SELECT a.descriptor_id,count(DISTINCT a.id),count(k.id),count(k.id) FILTER(WHERE k.value=:common)
                FROM specific_asset_id a JOIN {SUBJECT}_key k ON k.reference_id=a.id
                GROUP BY a.descriptor_id ORDER BY a.descriptor_id""",
            common=COMMON,
        )
        if [list(r) for r in counts] != [
            [1, 1, 1, 1],
            [2, assets, size, 0],
            [3, assets, size, size],
            [4, 1, 1, 1],
        ]:
            raise RuntimeError(
                f"BENCH-AASDESC-PEER-SKEW incorrect per-owner counts {counts}"
            )
        if interleave_assets:
            even = conn.run(
                "SELECT count(*) FROM specific_asset_id WHERE descriptor_id=2 AND id%2=0"
            )[0][0]
            odd = conn.run(
                "SELECT count(*) FROM specific_asset_id WHERE descriptor_id=3 AND id%2=1"
            )[0][0]
            if (even, odd) != (assets, assets):
                raise RuntimeError(
                    "BENCH-AASDESC-PEER-SKEW asset IDs did not alternate by owner"
                )
    return 4, size


def subject_trace(path):
    with gzip.open(path, "rt") as source:
        statements = json.load(source)
    stats = []
    operation = {}
    fields = (
        "Node Type",
        "Relation Name",
        "Index Name",
        "Actual Rows",
        "Actual Loops",
        "Rows Removed by Filter",
        "Rows Removed by Index Recheck",
        "Rows Removed by Join Filter",
        "Index Searches",
        "Shared Hit Blocks",
        "Shared Read Blocks",
        "Temp Read Blocks",
        "Temp Written Blocks",
    )
    for stmt in statements:
        if (
            len(statements) == 1
            or "SELECT basyx_enforcement.query_shell_descriptor_ids()"
            in stmt["Query Text"]
        ):
            operation = {
                "duration_ms": stmt["Statement Duration ms"],
                "shared_hit_blocks": stmt["Plan"].get("Shared Hit Blocks", 0),
                "shared_read_blocks": stmt["Plan"].get("Shared Read Blocks", 0),
            }
        nodes = [stmt["Plan"]]
        probes = []
        while nodes:
            node = nodes.pop()
            nodes.extend(node.get("Plans", []))
            if (
                node.get("Relation Name")
                in (
                    "specific_asset_id",
                    SUBJECT,
                    SUBJECT + "_key",
                    "descriptor_subject_lookup",
                )
                or "Rows Removed by Join Filter" in node
            ):
                probes.append({key: node[key] for key in fields if key in node})
        if any("Relation Name" in probe for probe in probes):
            stats.append(
                {
                    "duration_ms": stmt["Statement Duration ms"],
                    "shared_hit_blocks": stmt["Plan"].get("Shared Hit Blocks", 0),
                    "shared_read_blocks": stmt["Plan"].get("Shared Read Blocks", 0),
                    "nodes": probes,
                }
            )
    return {"operation": operation, "predicate_statements": stats}


if __name__ == "__main__":
    args = arguments("shell-descriptor-identifiers", configure=configure)
    if args.peer_skew and (not args.external_subject or args.axis != ["width"]):
        raise SystemExit(
            "--peer-skew requires --external-subject keys or assets and --axis width"
        )
    if args.interleave_assets and (
        not args.peer_skew or args.external_subject != "assets"
    ):
        raise SystemExit(
            "--interleave-assets requires --peer-skew --external-subject assets"
        )
    if args.external_subject:
        args.operation = "shell-descriptor-external-subject"
        fixture_seed = (
            partial(
                seed_peer_skew,
                layout=args.external_subject,
                interleave_assets=args.interleave_assets,
            )
            if args.peer_skew
            else partial(seed_subjects, layout=args.external_subject)
        )
        measure = subject_evidence
    else:
        fixture_seed, measure = seed, evidence
    run(
        args, __file__, fixture_seed, measure, dependencies=("identifier_benchmark.py",)
    )
