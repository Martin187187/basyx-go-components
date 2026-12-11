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


"""Verify one public DPP element lookup and its nested execution plans on each data axis."""

import argparse
import tempfile
from pathlib import Path
from urllib.parse import quote

from dpp_compound_patch import SECTION
from dpp_element_patch import seed, state
from dpp_fixture import configure_dpp_scopes, create_dpp_logins, dpp_role_environment
from dpp_patch import PATCH_RELATIONS
from fixture import Cluster, available_port, running_service, service_environment
from identity import Issuer
from run import collect_plans, costly_scans, extract_plans, file_hash, json_bytes, request, write_json
from shell_benchmark import read_rule


def check_response(port, path, token, body, previous=None):
    condition = {"If-None-Match": previous} if previous else {}
    status, actual, _, tag = request(port, token, "GET", path, headers=condition, timeout=300)
    expected_status = 304 if previous else 200
    if status != expected_status or actual != body or not tag or previous and tag != previous:
        raise RuntimeError(f"BENCH-ELEMENT-READ-WIRE unexpected {status} {actual[:256]!r} {tag!r}")
    return tag


def check_plans(plans):
    role = "dpp_visible_reader"
    fixed = [plan for plan in plans if plan["Session User"] == role and
             "basyx_enforcement.dpp_read_element(" in plan.get("Query Text", "")]
    business = PATCH_RELATIONS | {"property_element_payload", "submodel_element_payload"}
    policies = {"abac_policy_rules", "compiled_rule"}
    scans = [scan | {"query": plan["Query Text"][:260]} for plan in plans
             for scan in costly_scans([plan], business | policies, maximum=0, roles=[role])]
    scans.sort(key=lambda item: -item["rows"])
    wanted = [scan for scan in scans if scan["relation"] in business]
    if not fixed or not wanted or wanted[0]["rows"] > 128:
        raise RuntimeError(f"BENCH-ELEMENT-READ-PLAN unqualified protected work: fixed={len(fixed)}, business={wanted[:3]}")
    return {"fixed_calls": len(fixed), "largest_business_scans": wanted[:12],
            "largest_policy_scans": [scan for scan in scans if scan["relation"] in policies][:12]}


def work(args, cluster, issuer):
    rules = [read_rule(actor, "/v1/dpps/*") for actor in ["visible", "masked", *(f"inactive-{i}" for i in range(args.inactive_rules))]]
    rules[1]["FILTER"] = {"FRAGMENT": "$sme.P000000#value", "CONDITION": {"$boolean": False}}
    (cluster.work / "visible.json").write_bytes(json_bytes({"AllAccessPermissionRules": {"rules": rules}}))
    (cluster.work / "trust.json").write_bytes(json_bytes([{"issuer": issuer.url, "audience": issuer.audience}]))
    create_dpp_logins(cluster, args.profiles)
    identifier, counts = seed(args, cluster)
    configure_dpp_scopes(cluster, "roots", args)
    port = available_port()
    env = service_environment(cluster, "roots") | dpp_role_environment(cluster, "roots", "visible") | {
        "SERVER_PORT": str(port), "ABAC_ENABLED": "true", "REBAC_ENABLED": "false", "BASYX_HISTORY_MODE": "off",
        "ABAC_MANAGEMENT_API_ENABLED": "false", "ABAC_MODELPATH": str(cluster.work / "visible.json"),
        "OIDC_TRUSTLISTPATH": str(cluster.work / "trust.json"),
    }
    element = quote(f"$['{SECTION}']['P000000']", safe="")
    path = f"/v1/dpps/{quote(identifier, safe='')}/elements/{element}"
    before = state(cluster, identifier)
    tags = {}
    with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "ordinary.log"):
        for actor, expected in [("visible", b'"initial-000000"\n'), ("masked", b"")]:
            token = issuer.token(actor)
            tags[actor] = check_response(port, path, token, expected)
            check_response(port, path, token, b"", tags[actor])
        status, _, _, tag = request(port, issuer.token("ungranted"), "GET", path)
        if status != 403 or tag or tags["visible"] == tags["masked"]:
            raise RuntimeError("BENCH-ELEMENT-READ-DENY unexpected denial or validator")
    collect_plans(cluster, "roots", True, args.engine)
    try:
        with running_service(args.bin_dir / "dppapiservice", args.source, env, port, args.output / "traced.log"):
            offset = cluster.log.stat().st_size
            tag = check_response(port, path, issuer.token("visible"), b'"initial-000000"\n')
        plans = extract_plans(cluster.log, offset)
    finally:
        collect_plans(cluster, "roots", False, args.engine)
    write_json(args.output / "plans.json", plans)
    if state(cluster, identifier) != before or tag != tags["visible"]:
        raise RuntimeError("BENCH-ELEMENT-READ-STATE read changed a value, revision or validator")
    return {"axis": args.axis, "size": args.size, "counts": counts, "policies": len(rules),
            "visible_body": '"initial-000000"\n', "masked_body": "", "denied_status": 403,
            "replay_status": 304, "validators": tags, "executed": check_plans(plans),
            "sql_sha256": file_hash(args.source / "database/patches/1_2_6.sql"),
            "service_sha256": file_hash(args.bin_dir / "dppapiservice")}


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
    with tempfile.TemporaryDirectory(prefix="basyx-dpp-element-read-") as tmp, Cluster(Path(tmp), args.postgres_bin).running() as cluster, Issuer().running() as issuer:
        write_json(args.output / "results.json", work(args, cluster, issuer))


if __name__ == "__main__":
    main()
