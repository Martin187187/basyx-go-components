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

from identifier_benchmark import measure_pages
from identity import b64
from run import Read
from shell_benchmark import arguments, read_rule, run
from shell_descriptor_identifiers import (
    COMMON,
    RARE,
    SUBJECT,
    SUBJECT_IDS,
    seed_subjects,
    subject_dimensions,
)

ID = SUBJECT_IDS[-1]
ROUTE = "/shell-descriptors/" + b64(ID.encode())
PARENT = "$aasdesc#specificAssetIds[]"
SUBJECT_PATH = PARENT + ".externalSubjectId"
RELATIONS = (
    "aas_descriptor",
    "descriptor",
    "descriptor_payload",
    "specific_asset_id",
    "specific_asset_id_payload",
    SUBJECT,
    SUBJECT + "_key",
    SUBJECT + "_payload",
)


def seed_assets(cluster, axis, size):
    roots, _ = seed_subjects(cluster, axis, size, layout="assets")
    _, assets, _ = subject_dimensions(axis, size, "assets")
    with cluster.connect(axis) as conn:
        conn.run("UPDATE specific_asset_id SET value='SN-'||id")
        conn.run("""INSERT INTO descriptor_payload(descriptor_id,description_payload,displayname_payload,
                 administrative_information_payload) SELECT id,'[]','[]','{}' FROM descriptor""")
        conn.run(
            "INSERT INTO specific_asset_id_payload(specific_asset_id,semantic_id_payload) SELECT id,'{}' FROM specific_asset_id"
        )
        conn.run(
            f"INSERT INTO {SUBJECT}_payload(reference_id,parent_reference_payload) SELECT id,'{{}}' FROM {SUBJECT}"
        )
        conn.run("ANALYZE")
    return roots, assets


def policy():
    rules = []
    for actor, filters in (
        ("parent", [PARENT]),
        ("child", [SUBJECT_PATH]),
        ("both", [PARENT, SUBJECT_PATH]),
        ("restored", [PARENT, SUBJECT_PATH, None]),
    ):
        for fragment in filters:
            rule = read_rule(actor, "/shell-descriptors/*")
            if fragment:
                rule["FILTER"] = {
                    "FRAGMENT": fragment,
                    "CONDITION": {"$boolean": False},
                }
            rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


def expected(roots, assets, axis, show_subject):
    entries = []
    for pos in range(assets):
        item = {"name": "part", "value": "SN-" + str(roots + pos)}
        if show_subject:
            subjects = (
                [COMMON, RARE]
                if axis == "roots"
                else [RARE if pos == assets - 1 else COMMON]
            )
            item["externalSubjectId"] = {
                "type": "ExternalReference",
                "keys": [
                    {"type": "GlobalReference", "value": subject}
                    for subject in subjects
                ],
            }
        entries.append(item)
    return {"id": ID, "idShort": "Descriptor" + str(roots), "specificAssetIds": entries}


def evidence(args, cluster, axis, issuer, roots, width):
    narrow = expected(roots, width, axis, False)
    full = expected(roots, width, axis, True)
    header = {k: v for k, v in narrow.items() if k != "specificAssetIds"}
    rules = policy()
    records = []
    legacy_overlap = args.engine == "legacy"
    for actor, document, subjects_visible in (
        ("parent", header, False),
        ("child", narrow, False),
        ("both", full if legacy_overlap else narrow, legacy_overlap),
        ("restored", full, True),
    ):
        skipped = (
            ()
            if subjects_visible
            else (SUBJECT, SUBJECT + "_key", SUBJECT + "_payload")
        )
        if actor == "parent":
            skipped += ("specific_asset_id", "specific_asset_id_payload")
        cases = [(actor, actor, Read("GET", ROUTE, None, document))]
        records += measure_pages(
            args,
            cluster,
            axis,
            issuer,
            roots,
            width,
            cases,
            rules,
            ROUTE,
            "read_shell_descriptor",
            RELATIONS,
            skipped,
            plan_limits={
                name: width + 32
                for name in RELATIONS
                if name.startswith("specific_asset_id")
            },
            capture_wire_cache=True,
            nested_trace=width <= 1000 or actor == "parent",
        )
    return records


if __name__ == "__main__":
    opts = arguments(
        "shell-descriptor-asset-masks",
        description="Check whole-path READ grants on a wide specificAssetIds list.",
    )
    run(
        opts,
        __file__,
        seed_assets,
        evidence,
        dependencies=("identifier_benchmark.py", "shell_descriptor_identifiers.py"),
    )
