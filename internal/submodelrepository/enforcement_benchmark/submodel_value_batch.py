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


from dataclasses import dataclass
from functools import partial
import hashlib
import json
from urllib.parse import quote

from identity import b64
from run import collect_plans, extract_plans, prepare_read_companion, request, service, timings
from shell_benchmark import arguments, read_rule, rows_examined, run
from submodel_full_list import root_id, seed, value_string

RELATIONS = ("submodel", "submodel_element", "property_element", "resource_revision", "compiled_rule")
INITIAL = value_string(16)
WRITTEN = "updated"


@dataclass(frozen=True)
class ValuePatch:
    path: str
    payload: dict
    timeout: int

    def apply(self, port, token, etag=None):
        headers = None if etag is None else {"If-Match": etag}
        response = request(port, token, "PATCH", self.path, self.payload, headers, timeout=self.timeout)
        status, body, elapsed, next_etag = response
        if status != 204 or body or not next_etag:
            raise RuntimeError(f"BENCH-SMVALUE-PATCH expected 204 and validator, got {status} {body[:200]!r}")
        return elapsed, next_etag

    def verified(self, port, token):
        elapsed, _ = self.apply(port, token)
        return elapsed


def policy(profile, additional_rules):
    observer = read_rule("observer", "/submodels/*")
    writer = read_rule("editor", "/submodels/*")
    writer["ACL"]["RIGHTS"] = ["UPDATE"]
    writer["FILTER"] = {"FRAGMENT": "$sme#value", "CONDITION": {"$boolean": False}}
    if profile == "conditional":
        writer["FORMULA"] = {"$and": [writer["FORMULA"], {
            "$eq": [{"$field": "$sm#idShort"}, {"$strVal": "Model1"}],
        }]}
    rules = [observer, writer]
    rules.extend(read_rule(f"unrelated-{n}", "/submodels/*") for n in range(additional_rules))
    return {"AllAccessPermissionRules": {"rules": rules}}


def point_tag(port, tok, path, expected):
    status, body, _, etag = request(port, tok, path=path)
    if status != 200 or json.loads(body).get("value") != expected or not etag:
        raise RuntimeError(f"BENCH-SMVALUE-POINT expected {expected!r}, got {status} {body[:200]!r}")
    return etag


def write_tag(etag):
    return '"' + "-".join(etag.strip('"').split("-")[:2]) + '"'


def check_contract(port, editor, observer, patch, name, first_value):
    before = point_tag(port, observer, first_value, INITIAL)
    denied = request(port, observer, "PATCH", patch.path, {name: "denied"})
    if denied[0] != 403 or point_tag(port, observer, first_value, INITIAL) != before:
        raise RuntimeError("BENCH-SMVALUE-DENIAL denied write changed the resource")
    _, next_etag = patch.apply(port, editor, before)
    after = point_tag(port, observer, first_value, WRITTEN)
    if after == before or write_tag(after) != next_etag:
        raise RuntimeError("BENCH-SMVALUE-REVISION successful update did not publish its validator")
    stale = request(port, editor, "PATCH", patch.path, {name: "stale"}, {"If-Match": before})
    if stale[0] != 412 or point_tag(port, observer, first_value, WRITTEN) != after:
        raise RuntimeError("BENCH-SMVALUE-STALE stale write changed the resource")


def persisted(cluster, axis, owner, names):
    with cluster.connect(axis) as conn:
        return dict(conn.run(
            """SELECT e.id_short,p.value_text FROM submodel sm
               JOIN submodel_element e ON e.submodel_id=sm.id
               JOIN property_element p ON p.id=e.id
               WHERE sm.submodel_identifier=:owner
                 AND e.id_short=ANY(CAST(:names AS text[]))""",
            owner=owner, names=names,
        ))


def trace(args, cluster, axis, issuer, rules, patch):
    collect_plans(cluster, axis, True, args.engine)
    try:
        with service(args, cluster, axis, issuer, rules, axis + "-trace", False) as port:
            offset = cluster.log.stat().st_size
            patch.verified(port, issuer.token("editor"))
            plans = extract_plans(cluster.log, offset)
        (args.output / f"{axis}-plans.json").write_text(json.dumps(plans, default=str))
        if args.engine == "protected" and not any(
            plan.get("Session User") == "sm_protected_writer"
            and "patch_submodel_string_values" in plan.get("Query Text", "")
            for plan in plans
        ):
            raise RuntimeError("BENCH-SMVALUE-TRACE signed batch writer did not execute")
        return rows_examined(plans, RELATIONS)
    finally:
        collect_plans(cluster, axis, False, args.engine)


def measure(args, cluster, axis, issuer, roots, width):
    if args.members > width:
        raise ValueError(f"BENCH-SMVALUE-WIDTH {args.members} submitted members exceed stored width {width}")
    owner = root_id(1)
    root = "/submodels/" + quote(b64(owner.encode()), safe="")
    names = [f"P{n:08d}" for n in range(1, args.members + 1)]
    payload = dict.fromkeys(names, WRITTEN)
    unchanged = [f"P{width:08d}"] if args.members < width else []
    patch = ValuePatch(root + "/$value", payload, args.request_timeout)
    first_value = root + f"/submodel-elements/{names[0]}"
    rules = policy(args.policy, args.additional_rules)
    prepare_read_companion(args, cluster, axis, issuer, rules, axis, False)
    editor, observer = issuer.token("editor"), issuer.token("observer")
    result = []
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        check_contract(port, editor, observer, patch, names[0], first_value)
        for concurrency in args.concurrency:
            result.append(dict(
                axis=axis, roots=roots, target_width=width, submitted_members=args.members,
                policy=args.policy, unrelated_rules=args.additional_rules,
                **timings(port, editor, patch, concurrency, args.samples, args.warmups),
            ))
    stored = persisted(cluster, axis, owner, names + unchanged)
    if stored != (payload | dict.fromkeys(unchanged, INITIAL)):
        raise RuntimeError("BENCH-SMVALUE-STORED stored values differ from the committed update")
    plan_rows = trace(args, cluster, axis, issuer, rules, patch) if args.trace_db else None
    stored_digest = hashlib.sha256(json.dumps(stored, sort_keys=True).encode()).hexdigest()
    for observation in result:
        observation.update(stored_sha256=stored_digest, catalog_rows_examined=plan_rows)
    return result


def configure(parser):
    parser.add_argument("--service", choices=("aasenvironmentservice", "submodelrepositoryservice"),
                        default="submodelrepositoryservice")
    parser.add_argument("--policy", choices=("masked", "conditional"), default="masked")
    parser.add_argument("--additional-rules", type=int, default=0)
    parser.add_argument("--members", type=int, default=1)
    parser.add_argument("--request-timeout", type=int, default=300)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--trace-db", action="store_true")


if __name__ == "__main__":
    options = arguments("patch", description="Measure named Property updates through ordinary Submodel value PATCH.",
                        configure=configure)
    if options.members < 1 or options.additional_rules < 0 or options.request_timeout < 1 or options.warmups < 0:
        raise SystemExit("BENCH-SMVALUE-INPUT supply positive members and timeout with nonnegative rule and warmup counts")
    if options.members > 1 and "roots" in options.axis:
        raise SystemExit("BENCH-SMVALUE-INPUT vary submitted members on the width axis")
    options.service_executable = options.service
    options.point = False
    options.layout = "flat"
    options.profile = ["visible"]
    options.value = INITIAL
    options.mixed_leaves = False
    run(options, __file__, partial(seed, options), measure, dependencies=("submodel_full_list.py",), writer=True)
