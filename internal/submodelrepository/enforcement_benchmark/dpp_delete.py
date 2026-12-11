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


"""Measure the fixed passport DELETE and independently verify retained member state."""

import argparse
import tempfile
from pathlib import Path
from urllib.parse import quote

from dpp_element_patch import seed
from dpp_fixture import configure_dpp_scopes, create_dpp_logins
from dpp_patch import PATCH_RELATIONS, workers_environment
from fixture import Cluster, available_port, running_service
from identity import Issuer
from run import collect_plans, costly_scans, extract_plans, file_hash, json_bytes, request, write_json
from shell_benchmark import read_rule


def stored(cluster, identifier):
    with cluster.connect("roots") as conn:
        return {
            "shell": conn.run("SELECT aas_id FROM aas WHERE aas_id=:id", id=identifier),
            "metadata": conn.run(
                "SELECT submodel_identifier FROM submodel WHERE submodel_identifier=:id",
                id=identifier + "/submodels/DppMetadata",
            ),
            "retained": conn.run(
                """SELECT s.submodel_identifier,count(*),
                     encode(sha256(convert_to(string_agg(jsonb_build_array(e.id,e.idshort_path,
                       p.value_type,p.value_text)::text,'|' ORDER BY e.id),'UTF8')),'hex')
                   FROM submodel s JOIN submodel_element e ON e.submodel_id=s.id JOIN property_element p ON p.id=e.id
                   WHERE starts_with(s.submodel_identifier,:base) AND s.id_short<>'DppMetadata'
                   GROUP BY s.submodel_identifier""",
                base=identifier + "/submodels/",
            ),
            "revisions": conn.run(
                """SELECT kind,identifier,revision FROM resource_revision
                   WHERE identifier=:id OR starts_with(identifier,:base) ORDER BY kind,identifier""",
                id=identifier, base=identifier + "/submodels/",
            ),
        }


def remove(port, issuer, actor, path, condition, expected):
    status, body, _, tag = request(port, issuer.token(actor), "DELETE", path,
                                   headers={"If-Match": condition}, timeout=300)
    if status != expected or tag or (status == 204 and body):
        raise RuntimeError(f"BENCH-DPP-DELETE-WIRE expected {expected}, received {status} {tag!r} {body[:250]!r}")


def inspect(plans):
    role = "dpp_visible_writer"
    fixed = [plan for plan in plans if plan["Session User"] == role and
             "basyx_enforcement.delete_dpp(" in plan.get("Query Text", "")]
    business = PATCH_RELATIONS | {"asset_information", "thumbnail_file_element", "property_element_payload"}
    policies = {"abac_policy_rules", "compiled_rule"}
    relationships = {"rebac_grant", "rebac_invitation", "rebac_object_revision", "rebac_submodel_link", "rebac_derivation"}
    visits = sorted(costly_scans(plans, business | policies | relationships, maximum=0, roles=[role]),
                    key=lambda row: -row["rows"])
    groups = {name: [row for row in visits if row["relation"] in tables][:12]
              for name, tables in (("business", business), ("policy", policies), ("relationships", relationships))}
    if len(fixed) != 1 or not groups["business"] or groups["business"][0]["rows"] > 128:
        raise RuntimeError(f"BENCH-DPP-DELETE-WORK unqualified fixed calls or business scans {len(fixed)}, {groups['business'][:4]}")
    if not groups["policy"] or groups["policy"][0]["rows"] > 128:
        raise RuntimeError(f"BENCH-DPP-DELETE-POLICY selected rules exceed the bounded workload {groups['policy'][:4]}")
    return {"fixed_calls": len(fixed), "scans": groups}


def work(args, cluster, issuer):
    rules = [read_rule(user, "/v1/dpps/*") for user in
             ["reader", "eraser", *(f"inactive-{i}" for i in range(args.inactive_rules))]]
    for rule in rules[1:]:
        rule["ACL"]["RIGHTS"] = ["DELETE"]
    rules[1]["FILTER"] = {"FRAGMENT": "$sme.facilityId#value", "CONDITION": {"$boolean": False}}
    (cluster.work / "visible.json").write_bytes(json_bytes({"AllAccessPermissionRules": {"rules": rules}}))
    (cluster.work / "trust.json").write_bytes(json_bytes([{"issuer": issuer.url, "audience": issuer.audience}]))
    create_dpp_logins(cluster, args.profiles, writer=True)
    identifier, counts = seed(args, cluster)
    configure_dpp_scopes(cluster, "roots", args, writer=True)
    before = stored(cluster, identifier)
    if len(before["retained"]) != 1 or before["retained"][0][1] != counts[1]:
        raise RuntimeError("BENCH-DPP-DELETE-FIXTURE retained member cardinality differs")
    port = available_port()
    env = workers_environment(args, cluster, "roots", "visible", port)
    path = "/v1/dpps/" + quote(identifier, safe="")
    with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "ordinary.log"):
        remove(port, issuer, "reader", path, "*", 403)
        remove(port, issuer, "eraser", path, '"stale"', 412)
    if stored(cluster, identifier) != before:
        raise RuntimeError("BENCH-DPP-DELETE-PRECONDITION denied mutation changed persisted state")
    collect_plans(cluster, "roots", True, args.engine)
    try:
        with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "traced.log"):
            offset = cluster.log.stat().st_size
            remove(port, issuer, "eraser", path, "*", 204)
        plans = extract_plans(cluster.log, offset)
    finally:
        collect_plans(cluster, "roots", False, args.engine)
    write_json(args.output / "plans.json", plans)
    after = stored(cluster, identifier)
    if after["shell"] or after["metadata"] or after["retained"] != before["retained"] or after["revisions"] != before["revisions"]:
        raise RuntimeError("BENCH-DPP-DELETE-STATE committed graph, retained content or tombstones differ")
    return {"axis": args.axis, "counts": counts, "policies": len(rules), "statuses": [403, 412, 204],
            "before": before, "after": after, "executed": inspect(plans),
            "service_sha256": file_hash(args.bin_dir / "dppapiservice"),
            "sql_sha256": file_hash(args.source / "database/patches/1_2_6.sql")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "bin-dir", "postgres-bin", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--axis", choices=("roots", "width"), required=True)
    parser.add_argument("--size", type=int, default=120001)
    parser.add_argument("--inactive-rules", type=int, default=998)
    args = parser.parse_args()
    if args.size < 1 or args.inactive_rules < 0:
        parser.error("positive size and nonnegative rule count required")
    args.engine, args.profiles, args.pool_limit = "protected", ["visible"], 0
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="basyx-dpp-delete-") as tmp, Cluster(Path(tmp), args.postgres_bin).running() as cluster, Issuer().running() as issuer:
        write_json(args.output / "results.json", work(args, cluster, issuer))


if __name__ == "__main__":
    main()
