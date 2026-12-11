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

import argparse
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import count

from fixture import MODEL
from identity import b64
from mutation import WriteRevisions, fixture_json_hash, select_relationship_schema
from run import collect_plans, extract_plans, prepare_read_companion, request, service, timings, write_json
from shell_benchmark import TARGET, arguments, read_rule, rows_examined, run, seed_shells

COLLECTION = "Branch"
FIRST = "P00000001"
INITIAL = "initial-value"
NOISE = "untouched-value"
FOREIGN_SCOPE = "other-named-write"
FOREIGN_LOGIN = "sm_foreign_named_write"
SCOPE = "submodelrepositoryservice"
RELATIONS = ("submodel", "submodel_element", "property_element", "resource_revision", "compiled_rule")


def encoded_id(value):
    return b64(value.encode())


def routes(args):
    shell = "/shells/" + encoded_id(TARGET) if args.linked else ""
    base = shell + "/submodels/" + encoded_id(MODEL) + "/submodel-elements/" + COLLECTION
    point = base + "." + FIRST
    return (base if args.target == "collection" else point + "/$value"), point


def seed(args, cluster, axis, size):
    width = size if axis == "width" and args.width_mode == "addressed" else args.fixed_members
    sibling_count = size if axis == "width" and args.width_mode == "siblings" else 1
    root_count = size if axis == "roots" else 1
    if args.scope_controls and args.engine == "protected" and FOREIGN_LOGIN not in cluster.login_passwords:
        with cluster.connect("postgres") as conn:
            cluster.create_login(conn, FOREIGN_LOGIN)
    with cluster.connect(axis) as conn:
        # Keep cold foreign-key checks indexed on this disposable seed connection.
        conn.run("SET enable_seqscan=off")
        conn.run(
            """WITH owners AS (
              INSERT INTO submodel(submodel_identifier,id_short)
              SELECT CASE WHEN n=1 THEN :owner ELSE 'urn:basyx:fixture:unrelated:'||n END,'Model'||n
              FROM generate_series(1,CAST(:roots AS integer)) n RETURNING id
            ) INSERT INTO submodel_payload(submodel_id) SELECT id FROM owners""",
            owner=MODEL, roots=root_count,
        )
        conn.run(
            """WITH branch AS (
              INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
              SELECT id,CAST(:branch AS text),CAST(:branch AS text),10,0,0 FROM submodel WHERE submodel_identifier=:owner
              RETURNING id,submodel_id
            ), typed AS (INSERT INTO submodel_element_collection(id) SELECT id FROM branch),
            children AS (
              INSERT INTO submodel_element(submodel_id,parent_sme_id,root_sme_id,id_short,idshort_path,model_type,position,depth)
              SELECT b.submodel_id,b.id,b.id,'P'||lpad(n::text,8,'0') ,CAST(:branch AS text)||'.P'||lpad(n::text,8,'0'),11,n-1,1
              FROM branch b CROSS JOIN generate_series(1,CAST(:width AS integer)) n RETURNING id
            ) INSERT INTO property_element(id,value_type,value_text) SELECT id,24,:initial FROM children""",
            owner=MODEL, branch=COLLECTION, width=width, initial=INITIAL,
        )
        conn.run(
            """WITH unrelated AS (
              INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
              SELECT s.id,'Noise'||n,'Noise'||n,11,n,0 FROM submodel s
              CROSS JOIN LATERAL generate_series(1,CASE WHEN s.submodel_identifier=:owner THEN CAST(:siblings AS integer) ELSE 1 END) n
              RETURNING id
            ) INSERT INTO property_element(id,value_type,value_text) SELECT id,24,:noise FROM unrelated""",
            owner=MODEL, siblings=sibling_count, noise=NOISE,
        )
        conn.run(
            "INSERT INTO resource_revision(kind,identifier,revision) VALUES ('submodel',:model,nextval('basyx_resource_revision_seq'))",
            model=MODEL,
        )
        if args.linked:
            seed_shells(conn, 1)
            conn.run("""WITH r AS (INSERT INTO aas_submodel_reference(aas_id,position,type) VALUES(1,0,1) RETURNING id)
                INSERT INTO aas_submodel_reference_key(reference_id,position,type,value) SELECT id,0,20,:owner FROM r""", owner=MODEL)
        conn.run("ANALYZE")
    return root_count, width


def string_field(name, value):
    return {"$eq": [{"$field": name}, {"$strVal": value}]}


def policy(args, profile):
    _, point = routes(args)
    pattern = point.rsplit("/", 1)[0] + "/*"
    editor = read_rule("writer", pattern)
    editor["ACL"]["RIGHTS"] = ["UPDATE"]
    if profile == "conditional":
        editor["FORMULA"] = {"$and": [editor["FORMULA"], string_field("$sm#idShort", "Model1")]}
    if profile == "masked":
        editor["FILTER"] = {"FRAGMENT": "$sme#value", "CONDITION": {"$boolean": False}}
    rules = [editor, read_rule("observer", pattern)]
    old = read_rule("old-only", pattern)
    old["ACL"]["RIGHTS"] = ["UPDATE"]
    old["FORMULA"] = {"$and": [old["FORMULA"], string_field(f"$sme.{COLLECTION}.{FIRST}#value", INITIAL)]}
    rules.append(old)
    if args.linked:
        rules.extend(read_rule(actor, "/shells/*") for actor in ("writer", "observer", "old-only", "scoped", "foreign", "revoked"))
    rules.extend(read_rule(f"inactive-{i}", pattern) for i in range(args.additional_rules))
    return {"AllAccessPermissionRules": {"rules": rules}}


class NamedWrite:
    def __init__(self, args, cluster, axis, roots, width):
        self.args = args
        self.cluster, self.axis = cluster, axis
        self.roots, self.width = roots, width
        self.path, self.point = routes(args)
        self.serial = count(1)
        self.revisions = WriteRevisions(MODEL)
        self.put_values = []
        names = [f"P{i:08d}" for i in range(1, width + 1)]
        if args.target == "collection":
            self.document = json.dumps({"modelType": "SubmodelElementCollection", "value": [
                {"modelType": "Property", "idShort": name, "valueType": "xs:string",
                 "value": "WRITE_MARKER" if args.changed == "all" or name == FIRST else INITIAL}
                for name in names
            ]}, separators=(",", ":")).encode()
        else:
            self.document = b'"WRITE_MARKER"'
        self.before = read_state(self)

    def send(self, port, actor, value, headers=None, *, body=None):
        payload = self.document.replace(b"WRITE_MARKER", value.encode()) if body is None else body
        return request(port, actor, self.args.method, self.path, payload, headers, timeout=self.args.request_timeout)

    def verified(self, port, actor):
        value = f"write-{next(self.serial):012d}"
        status, body, elapsed, etag = self.send(port, actor, value)
        self.confirm(value, status, body, etag)
        return elapsed

    def confirm(self, value, status, body, etag):
        if status != 204 or body or bool(etag) != (self.args.method == "PATCH"):
            raise RuntimeError(f"BENCH-NAMED-WRITE-HTTP {status} {body[:300]!r} {etag!r}")
        if self.args.method == "PATCH":
            self.revisions.add(value, etag)
        else:
            self.put_values.append(value)

    def checkpoint(self):
        state = read_state(self)
        if state[2:] != self.before[2:]:
            raise RuntimeError("BENCH-NAMED-WRITE-DATA row identity, positions, unaffected data or value equality differs")
        if self.args.method == "PATCH":
            proof = self.revisions.check(self.before[1], state[1], state[0])
        else:
            if not self.put_values or state[0] != self.put_values[-1] or state[1] <= self.before[1]:
                raise RuntimeError("BENCH-NAMED-WRITE-PUT final committed value or revision did not match serial PUT")
            proof = {"verified_successes": len(self.put_values), "revision_before": self.before[1], "revision_after": state[1]}
        return {**proof, "value_sha256": hashlib.sha256(state[0].encode()).hexdigest()}

    def start_phase(self):
        self.before = read_state(self)
        self.revisions = WriteRevisions(MODEL)
        self.put_values = []


def read_state(writer):
    # Compare every typed Property and guard the exact physical address and sibling slot.
    with writer.cluster.connect(writer.axis) as conn:
        result = conn.run(
            """WITH records AS MATERIALIZED (
              SELECT s.submodel_identifier,e.id,e.idshort_path,e.model_type,e.position,e.parent_sme_id,e.root_sme_id,e.category,
                     p.id AS property_id,p.value_type,p.value_text
              FROM submodel s JOIN submodel_element e ON e.submodel_id=s.id LEFT JOIN property_element p ON p.id=e.id
            ), point AS (
              SELECT value_text FROM records WHERE submodel_identifier=:owner AND idshort_path=:point
            ) SELECT q.value_text,r.revision,
              encode(sha256(convert_to(string_agg(to_jsonb(row(e.submodel_identifier,e.id,e.idshort_path,e.model_type,
                e.position,e.parent_sme_id,e.root_sme_id,e.category,e.property_id,e.value_type))::text,E'\\n' ORDER BY e.id),'UTF8')),'hex'),
              count(*) FILTER(WHERE e.property_id IS NOT NULL),
              count(*) FILTER(WHERE e.submodel_identifier=:owner AND starts_with(e.idshort_path,:prefix)),
              (SELECT count(*) FROM submodel), count(*) FILTER(WHERE e.property_id IS NULL),
              bool_and((CASE WHEN e.property_id IS NULL THEN e.model_type=10
                WHEN e.submodel_identifier<>:owner OR NOT starts_with(e.idshort_path,:prefix) THEN e.value_text=:untouched AND e.value_type=24
                WHEN e.idshort_path=:point OR CAST(:all_members AS boolean) THEN e.value_text=q.value_text AND e.value_type=24
                ELSE e.value_text=:initial AND e.value_type=24 END) IS TRUE)
            FROM records e CROSS JOIN point q JOIN resource_revision r ON r.identifier=:owner AND r.kind='submodel'
            GROUP BY q.value_text,r.revision""",
            owner=MODEL, point=COLLECTION + "." + FIRST, prefix=COLLECTION + ".", untouched=NOISE, initial=INITIAL,
            all_members=writer.args.target == "collection" and writer.args.changed == "all",
        )
    siblings = writer.args.size if writer.axis == "width" and writer.args.width_mode == "siblings" else 1
    expected = (writer.width + writer.roots - 1 + siblings, writer.width, writer.roots, 1, True)
    if len(result) != 1 or tuple(result[0][3:]) != expected:
        raise RuntimeError(f"BENCH-NAMED-WRITE-STORAGE incomplete or inconsistent persisted values {result[:1]!r}")
    return tuple(result[0])


def read_point(port, observer, writer, current):
    status, raw, _, tag = request(port, observer, path=writer.point)
    expected = {"modelType": "Property", "idShort": FIRST, "valueType": "xs:string", "value": current[0]}
    concurrency = writer.revisions.etag(current[1]).strip('"')
    if status != 200 or json.loads(raw) != expected or not tag or not tag.strip('"').startswith(concurrency + "-"):
        raise RuntimeError(f"BENCH-NAMED-WRITE-POINT {status} {raw[:300]!r} ETag={tag!r}")
    return tag


def assert_denial(writer, response, expected, before):
    status, body, _, tag = response
    if status != expected or tag or read_state(writer) != before:
        raise RuntimeError(f"BENCH-NAMED-WRITE-DENIAL expected {expected}, got {status} {body[:300]!r}")
    return error_contract(status, body)


def error_contract(status, body):
    messages = json.loads(body).get("messages")
    if not messages:
        raise RuntimeError(f"BENCH-NAMED-WRITE-ERROR expected ordinary API error envelope for {status}")
    return {"status": status, "messages": [{k: entry[k] for k in ("code", "text", "correlationId") if k in entry}
                                          for entry in messages]}


def ordinary_controls(writer, port, issuer):
    actor, observer = issuer.token("writer"), issuer.token("observer")
    state = writer.before
    tag = read_point(port, observer, writer, state)
    ungranted = assert_denial(writer, writer.send(port, observer, "denied"), 403, state)
    denied_status = 500 if writer.args.method == "PATCH" else 403
    proposed = assert_denial(writer, writer.send(port, issuer.token("old-only"), "not-allowed"), denied_status, state)
    stale_proposed = assert_denial(writer, writer.send(port, issuer.token("old-only"), "not-allowed", {"If-Match": '"stale"'}),
                                   denied_status, state)
    value = "ordinary-control"
    status, raw, _, etag = writer.send(port, actor, value, {"If-Match": tag})
    writer.confirm(value, status, raw, etag)
    proof = writer.checkpoint()
    latest = read_state(writer)
    read_point(port, observer, writer, latest)
    stale = assert_denial(writer, writer.send(port, actor, "stale", {"If-Match": tag}), 412, latest)
    with ThreadPoolExecutor(max_workers=2) as pool:
        matching = writer.revisions.etag(latest[1])
        results = [(value, pool.submit(writer.send, port, actor, value, {"If-Match": matching}))
                   for value in ("overlap-first", "overlap-second")]
        responses = [(value, next_result.result()) for value, next_result in results]
    if sorted(response[0] for _, response in responses) != [204, 412]:
        raise RuntimeError(f"BENCH-NAMED-WRITE-OVERLAP expected 204 and 412, got {responses!r}")
    for value, (status, raw, _, etag) in responses:
        if status == 204:
            writer.confirm(value, status, raw, etag)
        else:
            if etag:
                raise RuntimeError("BENCH-NAMED-WRITE-OVERLAP rejected write emitted a validator")
            losing_write = error_contract(status, raw)
    return {"initial": proof, "overlap": writer.checkpoint(),
            "http": {"proposed_stale": stale_proposed, "ungranted": ungranted, "proposed": proposed, "stale": stale, "overlap": losing_write}}


def seed_grants(writer, issuer, scope, actors):
    with writer.cluster.connect(writer.axis) as conn:
        select_relationship_schema(conn, True, scope)
        member = conn.run("SELECT auth_uuid::text FROM public.submodel WHERE submodel_identifier=:owner", owner=MODEL)[0][0]
        object_key = "element:" + member + "." + hashlib.sha256(COLLECTION.encode()).hexdigest()[:32]
        for actor in actors:
            subject = "user:" + encoded_id(issuer.url) + "." + encoded_id(actor)
            conn.run(
                """INSERT INTO rebac_grant(object_key,object_type,object_uuid,element_path,relation,
                   subject_type,subject_key,subject_issuer,subject_name,created_by)
                   VALUES(:key,'element',CAST(:owner AS uuid),:path,'editor','user',:subject,:issuer,:actor,'fixture')""",
                key=object_key, owner=member, path=COLLECTION, subject=subject, issuer=issuer.url, actor=actor,
            )


def scope_controls(writer, issuer, rules):
    args, cluster, axis = writer.args, writer.cluster, writer.axis
    seed_grants(writer, issuer, SCOPE, ("scoped", "revoked"))
    seed_grants(writer, issuer, FOREIGN_SCOPE, ("foreign",))
    with service(args, cluster, axis, issuer, rules, axis + "-scope", True) as port:
        writer.start_phase()
        assert_denial(writer, writer.send(port, issuer.token("foreign"), "foreign-scope"), 403, writer.before)
        writer.verified(port, issuer.token("scoped"))
        allowed = writer.checkpoint()
        before = read_state(writer)
        with cluster.connect(axis) as blocker, ThreadPoolExecutor(max_workers=1) as pool:
            select_relationship_schema(blocker, True, SCOPE)
            blocker.run("BEGIN")
            pid = blocker.run("SELECT pg_backend_pid()")[0][0]
            blocker.run("DELETE FROM rebac_grant WHERE object_type='element' AND subject_name='revoked'")
            pending = pool.submit(writer.send, port, issuer.token("revoked"), "revoked-after-admission")
            try:
                wait_for_writer_lock(cluster, axis, pid, pending)
            finally:
                blocker.run("COMMIT")
            refusal = pending.result()
        code = 404 if args.target == "collection" and args.method == "PATCH" else 403
        assert_denial(writer, refusal, code, before)
    peer = "aasenvironmentservice" if args.service != "aasenvironmentservice" else (
        "aasrepositoryservice" if args.linked else "submodelrepositoryservice"
    )
    peer_args = argparse.Namespace(**(vars(args) | {"service_executable": peer,
                                                    "policy_scope": SCOPE if peer == "aasrepositoryservice" else None}))
    with service(peer_args, cluster, axis, issuer, rules, axis + "-scope-peer", True) as port:
        writer.start_phase()
        writer.verified(port, issuer.token("scoped"))
        shared = writer.checkpoint()
    return {"allowed": allowed, "same_scope_peer": shared, "peer_service": peer,
            "foreign_scope": 403, "locked_revocation": code}


def wait_for_writer_lock(cluster, axis, blocker, pending):
    deadline = time.monotonic() + 8
    with cluster.connect(axis) as observer:
        while time.monotonic() < deadline:
            if observer.run("""SELECT EXISTS(SELECT FROM pg_stat_activity WHERE usename='sm_protected_writer'
                    AND CAST(:pid AS integer)=ANY(pg_blocking_pids(pid)))""", pid=blocker)[0][0]:
                return
            if pending.done():
                raise RuntimeError(f"BENCH-NAMED-WRITE-LOCK escaped the held grant {pending.result()[:2]!r}")
            time.sleep(.025)
    raise RuntimeError("BENCH-NAMED-WRITE-LOCK guarded write did not recheck locked authority")


def trace(writer, issuer, rules, label):
    args, axis, cluster = writer.args, writer.axis, writer.cluster
    writer.start_phase()
    collect_plans(cluster, axis, True, args.engine, nested=writer.width <= 1001)
    try:
        with service(args, cluster, axis, issuer, rules, label + "-diagnostic", False) as port:
            offset = cluster.log.stat().st_size
            writer.verified(port, issuer.token("writer"))
            plans = extract_plans(cluster.log, offset)
        function = "mutate_named_element" if args.target == "collection" else "patch_property_scalar_value"
        if args.engine == "protected" and not any(
            row.get("Session User") == "sm_protected_writer" and function in row.get("Query Text", "") for row in plans
        ):
            raise RuntimeError("BENCH-NAMED-WRITE-TRACE missing exact signed PostgreSQL write")
        write_json(args.output / (label + "-plans.json"), plans)
        return {"observed_rows": rows_examined(plans, RELATIONS), "committed": writer.checkpoint(),
                "nested_statements": writer.width <= 1001 and args.engine == "protected"}
    finally:
        collect_plans(cluster, axis, False, args.engine)


def evidence(args, cluster, axis, issuer, roots, width):
    cases = []
    for profile in args.profile:
        rules = policy(args, profile)
        writer = NamedWrite(args, cluster, axis, roots, width)
        if writer.before[0] != INITIAL:
            raise RuntimeError("BENCH-NAMED-WRITE-SEED fixtures must start with the expected values")
        prepare_read_companion(args, cluster, axis, issuer, rules, axis, False)
        runs = []
        with service(args, cluster, axis, issuer, rules, axis, False) as port:
            controls = ordinary_controls(writer, port, issuer)
            if not args.verify_only:
                for concurrency in args.concurrency:
                    writer.start_phase()
                    recorded = timings(port, issuer.token("writer"), writer, concurrency, args.samples, args.warmups)
                    runs.append({**recorded, "committed": writer.checkpoint(),
                                 "named_write_members": width if args.width_mode == "addressed" else args.size,
                                 "named_write_policy": fixture_json_hash(rules), "named_write_warmups": args.warmups})
        operation = f"named-{args.target}-{args.method.lower()}"
        label = f"{operation}-{axis}-{args.width_mode}-{profile}"
        row = dict(
            axis=axis, size=args.size, profile=f"{operation}/{args.service}/{args.linked}/{args.width_mode}/{args.changed}/{profile}",
            rules=len(rules["AllAccessPermissionRules"]["rules"]), operation=operation,
            policy_sha256=fixture_json_hash(rules), request_sha256=hashlib.sha256(writer.document).hexdigest(),
            response_sha256=fixture_json_hash({"status": 204, "body": "", "etag": args.method == "PATCH",
                                              "rejections": controls["http"]}),
            row_counts=[roots, width, writer.before[3]], runs=runs, controls=controls,
            fixture_identity=[writer.before[2], writer.path], denied_status=403,
        )
        if args.scope_controls and args.engine == "protected":
            row["scope_controls"] = scope_controls(writer, issuer, rules)
        if args.trace_db:
            row["diagnostic"] = trace(writer, issuer, rules, label)
        cases.append(row)
    return cases


def configure(parser):
    parser.add_argument("--service", choices=("submodelrepositoryservice", "aasenvironmentservice", "aasrepositoryservice"), default="submodelrepositoryservice")
    parser.add_argument("--method", choices=("PATCH", "PUT"), default="PATCH")
    parser.add_argument("--target", choices=("collection", "property"), default="collection")
    parser.add_argument("--linked", action="store_true")
    parser.add_argument("--width-mode", choices=("addressed", "siblings"), default="addressed")
    parser.add_argument("--fixed-members", type=int, default=8)
    parser.add_argument("--changed", choices=("one", "all"), default="one")
    parser.add_argument("--additional-rules", type=int, default=0)
    parser.add_argument("--request-timeout", type=int, default=300)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--trace-db", action="store_true")
    parser.add_argument("--scope-controls", action="store_true")
    parser.add_argument("--verify-only", action="store_true")


def main():
    opts = arguments("patch", ("claim", "conditional", "masked"), "Compare ordinary named Property and Collection writes.",
                     configure=configure, multiple_sizes=True)
    if not opts.linked and opts.service == "aasrepositoryservice" or opts.linked and opts.service == "submodelrepositoryservice":
        raise SystemExit("BENCH-NAMED-WRITE-MOUNT select a compatible direct or Shell-linked service")
    if opts.target == "property" and (opts.method != "PATCH" or opts.changed != "one"):
        raise SystemExit("BENCH-NAMED-WRITE-TARGET the String Property workload uses PATCH and one value")
    if opts.method == "PUT" and not opts.verify_only and opts.concurrency != [1]:
        raise SystemExit("BENCH-NAMED-WRITE-PUT use --concurrency 1 for an exact ordered PUT receipt")
    if min(opts.request_timeout, opts.fixed_members) < 1 or min(opts.warmups, opts.additional_rules) < 0:
        raise SystemExit("BENCH-NAMED-WRITE-COUNTS require positive timeouts and fixed widths, nonnegative rule and warmup counts")
    scopes = [{"name": FOREIGN_SCOPE, "logins": [FOREIGN_LOGIN]}] if opts.scope_controls else []
    opts.output.mkdir(parents=True, exist_ok=False)
    opts.service_executable = opts.service
    opts.policy_scope = SCOPE if opts.service == "aasrepositoryservice" else None
    opts.service_limits = {"SERVER_STRICTVERIFICATION": "off", "BASYX_HISTORY_MODE": "off"}
    entries = []
    # Isolate each size/policy fixture so controls cannot inherit prior values, revisions, or SQL plans.
    for size in opts.sizes:
        for profile in opts.profile:
            run_args = argparse.Namespace(**(vars(opts) | {"size": size, "profile": [profile], "output": opts.output / f"{size}-{profile}"}))
            report = run(run_args, __file__, partial(seed, run_args), evidence, dependencies=("mutation.py",),
                         writer=True, manager=opts.scope_controls, additional_scopes=scopes)
            entries.extend(report["rows"])
    result = {k: v for k, v in report.items() if k not in ("rows", "qualification")}
    result.update(workloads=entries, warmups=opts.warmups, parallel_warmups=opts.warmups,
                  recording="off", controller_mode=opts.controller_mode, control_grants=opts.control_grants)
    if opts.verify_only:
        result["qualification"] = "responses-and-plans"
    write_json(opts.output / "results.json", result)


if __name__ == "__main__":
    main()
