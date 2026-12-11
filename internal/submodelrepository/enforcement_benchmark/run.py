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
import base64
import contextlib
import hashlib
import http.client
import json
import math
import os
import platform
import random
import re
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import product
from pathlib import Path

import prototype
from fixture import (
    MODEL,
    PROPERTY,
    VALUE,
    Cluster,
    available_port,
    grow,
    grow_supplemental_keys,
    migrate,
    provision,
    provision_runtime,
    running_service,
    service_environment,
)
from identity import Issuer, b64
from mutation import CREATOR_PROFILES, StringPatch, SubmodelCreate, seed_creator_group
from recording import recorder
from resources import observe_processes

SUPPLEMENTAL_MATCH = {"supplemental-match-present", "supplemental-match-absent"}
ROOT_PATH = f"/submodels/{b64(MODEL.encode())}"
PATH = f"{ROOT_PATH}/submodel-elements/{PROPERTY}"
COLLECTION_PATH = PATH.rsplit("/", 1)[0] + "/Collection"
QUERY = "/query/submodels"


def positive_sizes(value):
    sizes = [int(s) for s in value.split(",")]
    if min(sizes) < 1 or sizes != sorted(set(sizes)):
        raise argparse.ArgumentTypeError("supply increasing positive integers")
    return sizes


def arguments():
    parser = argparse.ArgumentParser(
        description="Measure real policy-enforced Property reads on isolated PostgreSQL."
    )
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument(
        "--service-executable",
        default="submodelrepositoryservice",
        help="use the standalone example binary when benchmarking the prototype",
    )
    parser.add_argument(
        "--source", type=Path, required=True, help="source tree matching the binaries"
    )
    parser.add_argument(
        "--revision",
        required=True,
        help="commit used to build the two supplied binaries",
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="new result directory"
    )
    parser.add_argument(
        "--widths", type=positive_sizes, default=[10, 1000, 10000, 120000]
    )
    parser.add_argument("--roots", type=positive_sizes, default=[10000, 120000])
    parser.add_argument("--concurrency", type=positive_sizes, default=[1, 8, 32])
    parser.add_argument("--rules", type=positive_sizes, default=[1, 10])
    parser.add_argument(
        "--named-objects",
        type=int,
        default=0,
        help="use this many concrete IDENTIFIABLE Submodel selectors per rule, with one matching model",
    )
    parser.add_argument(
        "--named-object-kind",
        choices=["identifiable", "referable"],
        default="identifiable",
        help="use named Submodel or named SubmodelElement policy objects",
    )
    parser.add_argument(
        "--query-id-short",
        action="store_true",
        help="conjoin the caller's finite ID query with an exact idShort match for Model1",
    )
    parser.add_argument(
        "--operation",
        choices=[
            "property",
            "collection",
            "root-metadata",
            "patch",
            "create",
            "query-first",
            "query-next",
        ],
        default="property",
    )
    parser.add_argument(
        "--engine",
        choices=["normal", "migrated", "protected", "prototype"],
        default="normal",
    )
    parser.add_argument(
        "--policies",
        nargs="+",
        choices=[
            "visible",
            "masked",
            "masked-collection-path",
            "conditional",
            "supplemental-present",
            "supplemental-absent",
            "supplemental-match-present",
            "supplemental-match-absent",
            "viewer",
            "overlap",
            "creator",
            "creator-overlap",
            "missing-value",
            "qualified-missing-value",
            "late-present-value",
            "qualified-late-present-value",
            "masked-missing-value",
            "masked-qualified-missing-value",
        ],
        default=["visible", "masked"],
        help="enabled policy profiles",
    )
    parser.add_argument(
        "--value-bytes",
        type=int,
        default=len(VALUE),
        help="bytes in the target Property, from 1 to 32 MiB",
    )
    parser.add_argument(
        "--value-pattern",
        choices=["repeat", "seeded"],
        default="repeat",
        help="seeded values have lower compressibility than a repeated string",
    )
    parser.add_argument(
        "--samples", type=int, default=100, help="requests per scenario per concurrency"
    )
    parser.add_argument("--warmups", type=int, default=8)
    parser.add_argument(
        "--properties-per-root",
        type=int,
        default=1,
        help="sibling Properties per Submodel on the roots axis",
    )
    parser.add_argument(
        "--collection-children",
        type=int,
        default=1,
        help="number of Properties returned by a collection GET",
    )
    parser.add_argument(
        "--create-properties",
        type=int,
        default=1,
        help="typed Properties per submitted Submodel",
    )
    parser.add_argument(
        "--create-shape", choices=("flat", "collection"), default="flat"
    )
    parser.add_argument(
        "--supplemental-skew",
        action="store_true",
        help="also give the addressed Submodel one supplemental reference per independent root",
    )
    parser.add_argument(
        "--predicate-needle",
        default="missing-value-sentinel",
        help="string tested by the missing-value policy profiles",
    )
    parser.add_argument(
        "--recording",
        choices=["off", "audit"],
        default="off",
        help="full audit snapshots for string Property PATCH",
    )
    parser.add_argument(
        "--extra-target-properties",
        type=int,
        default=0,
        help="additional sibling Properties on the addressed Submodel of the root-count axis",
    )
    parser.add_argument(
        "--controller-mode",
        choices=["publisher", "follower"],
        default="publisher",
        help="nominate a separate startup policy publisher for protected read-only follower runs",
    )
    parser.add_argument(
        "--control-grants",
        choices=["restricted", "development"],
        help="protected engine defaults to a runtime without raw business-table privileges",
    )
    parser.add_argument(
        "--trace-concurrency",
        type=int,
        default=0,
        help="trace capability checks while a fresh service pool expands to this many simultaneous requests",
    )
    parser.add_argument(
        "--parallel-warmups",
        type=int,
        default=0,
        help="extra verified requests per concurrent client immediately before that timed lane",
    )
    parser.add_argument(
        "--resource-requests",
        type=int,
        default=0,
        help="separate process memory and CPU observations across this many verified requests",
    )
    parser.add_argument(
        "--restart-samples",
        type=int,
        default=0,
        help="separate first-request observations after restarting only the disposable PostgreSQL and service",
    )
    parser.add_argument(
        "--representation",
        choices=["normal", "metadata", "value", "reference", "path"],
        default="normal",
        help="public representation to request on element GET",
    )
    parser.add_argument(
        "--reference-target",
        choices=[PROPERTY, "Collection.Child1", "submodel"],
        default=PROPERTY,
        help="fixture resource addressed by the reference workload",
    )
    args = parser.parse_args()
    validate_service_options(parser, args)
    validate_sizes(parser, args)
    validate_operation(parser, args)
    for key in ("postgres_bin", "bin_dir", "source", "output"):
        setattr(args, key, getattr(args, key).resolve())
    return args


def validate_service_options(parser, args):
    if args.operation == "root-metadata" and (
        args.engine not in ("normal", "protected")
        or set(args.policies)
        - (
            {"visible", "masked", "conditional", "viewer", "overlap"}
            | SUPPLEMENTAL_MATCH
        )
    ):
        parser.error(
            "root metadata requires a normal or protected service and supported read policies"
        )
    if args.supplemental_skew and not any(
        p.startswith("supplemental-") for p in args.policies
    ):
        parser.error("--supplemental-skew requires a supplemental predicate")
    if (
        SUPPLEMENTAL_MATCH.intersection(args.policies)
        and args.operation != "root-metadata"
    ):
        parser.error("supplemental MATCH profiles require root metadata")
    if {"supplemental-present", "supplemental-absent"}.intersection(args.policies) and (
        args.operation != "property"
        or args.representation not in ("normal", "reference")
        or args.representation == "reference"
        and args.reference_target != "submodel"
    ):
        parser.error(
            "supplemental predicates require a normal Property GET or direct Submodel reference"
        )
    if "masked-collection-path" in args.policies and (
        args.operation != "collection" or args.representation != "path"
    ):
        parser.error("masked-collection-path requires an addressed Collection /$path")
    if args.reference_target != PROPERTY and args.representation != "reference":
        parser.error("--reference-target requires --representation reference")
    if args.representation == "reference" and (
        args.operation != "property"
        or set(args.policies)
        - {
            "visible",
            "masked",
            "viewer",
            "overlap",
            "supplemental-present",
            "supplemental-absent",
        }
    ):
        parser.error(
            "reference benchmarking requires Property and a supported point policy"
        )
    if args.representation != "normal" and (
        args.operation not in ("collection", "property") or args.engine == "prototype"
    ):
        parser.error(
            "representation selection requires a regular element GET on the service"
        )
    if args.restart_samples < 0:
        parser.error("--restart-samples cannot be negative")
    if args.control_grants is None:
        args.control_grants = (
            "restricted" if args.engine == "protected" else "development"
        )
    if (
        args.controller_mode == "follower"
        and args.engine == "protected"
        and args.control_grants != "restricted"
    ):
        parser.error(
            "the protected follower profile requires restricted control grants"
        )
    if args.control_grants == "restricted" and args.engine != "protected":
        parser.error("restricted control grants require a protected engine")


def validate_sizes(parser, args):
    if args.trace_concurrency < 0:
        parser.error("--trace-concurrency cannot be negative")
    if args.parallel_warmups < 0:
        parser.error("--parallel-warmups cannot be negative")
    if args.resource_requests < 0:
        parser.error("--resource-requests cannot be negative")
    if args.extra_target_properties < 0:
        parser.error("--extra-target-properties cannot be negative")
    if args.create_shape != "flat" and args.operation != "create":
        parser.error("--create-shape requires a Submodel create workload")
    if args.create_properties < 1:
        parser.error("--create-properties must be positive")
    if args.collection_children < 1:
        parser.error("--collection-children must be positive")
    if args.properties_per_root < 1:
        parser.error("--properties-per-root must be positive")
    if args.samples < max(args.concurrency) or args.warmups < 1:
        parser.error(
            "--samples must cover the largest concurrency and --warmups must be positive"
        )
    if not 1 <= args.value_bytes <= 32 * 1024 * 1024:
        parser.error("--value-bytes must be between 1 and 33554432")


def validate_operation(parser, args):
    if args.query_id_short and (
        args.engine == "prototype" or not args.operation.startswith("query-")
    ):
        parser.error("--query-id-short requires an ordinary identifier query")
    if (
        args.service_executable == "aasenvironmentservice"
        and args.engine == "protected"
        and args.controller_mode != "follower"
    ):
        parser.error(
            "the protected AAS Environment requires --controller-mode follower"
        )
    if args.named_objects < 0:
        parser.error("--named-objects cannot be negative")
    if args.named_object_kind == "referable" and (
        not args.named_objects
        or args.operation != "property"
        or args.reference_target != PROPERTY
    ):
        parser.error(
            "named REFERABLE selectors require a Property operation and a positive --named-objects count"
        )
    if args.named_objects and (
        args.engine == "prototype"
        or args.operation not in ("property", "query-first", "query-next")
        or any(profile.endswith("late-present-value") for profile in args.policies)
    ):
        parser.error(
            "named-object workloads use a regular point or identifier-page read of the first model"
        )
    if args.controller_mode == "follower" and (
        args.engine not in ("normal", "protected")
        or args.operation in ("create", "patch")
    ):
        parser.error(
            "the follower profile requires a matched legacy or protected read operation"
        )
    if args.recording == "audit" and args.operation != "patch":
        parser.error("audit recording requires --operation patch")
    if args.operation == "collection" and (
        args.engine == "prototype"
        or set(args.policies)
        - {"visible", "masked", "viewer", "masked-collection-path"}
    ):
        parser.error(
            "collection GET requires visible, masked or viewer policies on a service engine"
        )
    if args.operation.startswith("query-") and (
        args.engine == "prototype"
        or set(args.policies) - {"visible", "conditional", "viewer"}
    ):
        parser.error(
            "query pages require a service engine and visible, conditional or viewer policies"
        )
    if CREATOR_PROFILES.intersection(args.policies) and args.operation != "create":
        parser.error("repository creator profiles require --operation create")
    write_profiles = {"visible", "masked", "conditional"}
    if args.operation == "create":
        write_profiles.update(CREATOR_PROFILES)
    if args.operation in ("patch", "create") and (
        args.engine not in ("normal", "protected")
        or set(args.policies) - write_profiles
        or args.value_bytes != len(VALUE)
    ):
        parser.error(
            "writes require normal or protected mode, short string values and a supported write policy"
        )
    if args.engine == "prototype" and (
        set(args.policies) - {"visible", "masked"} or args.rules != [1]
    ):
        parser.error(
            "the prototype has a fixed policy; use --rules 1 --policies visible masked"
        )


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def read_mask_fragment(operation, profile, point_path):
    if operation == "root-metadata":
        return "$sm#idShort"
    if operation == "create":
        return "$sme#value"
    if profile == "masked-collection-path":
        return "$sme.Collection#value"
    if operation == "collection" or point_path.startswith(COLLECTION_PATH + ".Child1/"):
        return "$sme.Collection.Child1#value"
    return "$sme.Reading#value"


def policy(
    profile,
    count,
    operation,
    needle,
    point_path,
    suffix,
    named_objects=0,
    named_object_kind="identifiable",
):
    rules = []
    route = point_path + "/$value" if operation == "patch" else point_path
    if operation.startswith("query-"):
        route = QUERY
    elif operation == "create":
        route = "/submodels"
    elif operation == "collection":
        route = COLLECTION_PATH + suffix
    elif operation == "root-metadata":
        route = ROOT_PATH + "/$metadata"
    field, value = (
        ("$sme#idShort", PROPERTY)
        if not operation.startswith("query-") and operation != "root-metadata"
        else ("$sm#idShort", "Model1")
    )
    if operation == "create":
        field, value = "$sm#idShort", "Allowed"
    right = {"create": "CREATE", "patch": "UPDATE"}.get(operation, "READ")
    objects = [{"ROUTE": route}]
    if named_objects:
        names = [f"urn:basyx:benchmark:unrelated:{i}" for i in range(named_objects - 1)]
        names.append(MODEL)
        if named_object_kind == "referable":
            objects = [
                {"REFERABLE": "$sme(" + json.dumps(name) + ")." + PROPERTY}
                for name in names
            ]
        else:
            objects = [
                {"IDENTIFIABLE": "$sm(" + json.dumps(name) + ")"} for name in names
            ]
    for index in range(count):
        subject = (
            "reader"
            if index == count - 1 and profile not in ("viewer", "creator")
            else f"other-{index}"
        )
        rule = {
            "ACL": {
                "ACCESS": "ALLOW",
                "RIGHTS": [right],
                "ATTRIBUTES": [{"CLAIM": "sub"}],
            },
            "OBJECTS": objects,
            "FORMULA": {
                "$eq": [{"$attribute": {"CLAIM": "sub"}}, {"$strVal": subject}]
            },
        }
        if profile == "conditional":
            rule["FORMULA"] = {
                "$and": [
                    rule["FORMULA"],
                    {"$eq": [{"$field": field}, {"$strVal": value}]},
                ]
            }
        if profile.startswith("supplemental-"):
            condition = {
                "$eq": [
                    {"$field": "$sm#supplementalSemanticIds[].keys[].value"},
                    {"$strVal": needle},
                ]
            }
            predicate = (
                {"$not": condition} if profile == "supplemental-absent" else condition
            )
            if profile in SUPPLEMENTAL_MATCH:
                fragment = "$sm#supplementalSemanticIds[]"
                rule["FILTERLIST"] = [
                    {"FRAGMENT": selector, "MATCH": True, "CONDITION": condition}
                    for selector in (fragment, fragment + ".keys[]")
                ]
            else:
                rule["FORMULA"] = {"$and": [rule["FORMULA"], predicate]}
        if profile.endswith(("missing-value", "present-value")):
            selector = "$sme.Reading#value" if "qualified" in profile else "$sme#value"
            condition = {"$eq": [{"$field": selector}, {"$strVal": needle}]}
            if profile.endswith("missing-value"):
                condition = {"$not": condition}
            rule["FORMULA"] = {"$and": [rule["FORMULA"], condition]}
        if profile.startswith("masked") or profile in ("overlap", "creator-overlap"):
            rule["FILTER"] = {
                "FRAGMENT": read_mask_fragment(operation, profile, point_path),
                "CONDITION": {"$boolean": False},
            }
        rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


@contextlib.contextmanager
def service(
    args,
    cluster,
    axis,
    issuer,
    rules,
    label,
    rebac,
    pids=None,
    control_login="sm_runtime",
    executable=None,
):
    binary = executable or args.service_executable
    environment = binary == "aasenvironmentservice"
    port = available_port()
    model = cluster.work / "policy.json"
    trust = cluster.work / "trust.json"
    model.write_bytes(json_bytes(rules))
    trust.write_text(json.dumps([{"issuer": issuer.url, "audience": issuer.audience}]))
    env = service_environment(cluster, axis)
    env.update(
        SERVER_PORT=str(port),
        ABAC_ENABLED="true",
        ABAC_MODELPATH=str(model),
        ABAC_POLICY_FILE_IMPORT="always",
        OIDC_TRUSTLISTPATH=str(trust),
        RLS_PV_ENABLED="false",
    )
    settings = getattr(args, "service_limits", {})
    env.update(settings)
    target_scope = getattr(args, "policy_scope", None) if binary == args.service_executable else None
    if environment or target_scope:
        env["ABAC_POLICY_SCOPE"] = target_scope or "submodelrepositoryservice"
        if args.engine == "protected":
            env["ABAC_POLICY_FILE_IMPORT"] = "never"
    if args.recording == "audit":
        env.update(
            BASYX_HISTORY_MODE="audit",
            BASYX_HISTORY_FULL_SNAPSHOT_INTERVAL="1",
            BASYX_AUDIT_IDENTITY_MODE="none",
            ABAC_POLICY_SCOPE="submodelrepositoryservice",
        )
    if args.engine == "prototype":
        env.update(prototype.service_settings(cluster, axis, issuer))
    if args.engine in ("migrated", "protected"):
        env.update(RLS_PV_ENABLED="true", POSTGRES_DSN=cluster.dsn(axis, control_login))
    if args.engine == "protected":
        env.update(
            RLS_PV_BINDING_KEY_FILE=str(cluster.work / "binding-key"),
            RLS_PV_PROTECTED_READER_DSN=cluster.dsn(axis, "sm_protected"),
        )
        if args.recording != "audit" and args.operation in ("patch", "create", "delete", "put"):
            env.update(
                RLS_PV_WRITER_BINDING_KEY_FILE=str(cluster.work / "writer-binding-key"),
                RLS_PV_PROTECTED_WRITER_DSN=cluster.dsn(axis, "sm_protected_writer"),
            )
    if rebac:
        env.update(REBAC_ENABLED="true", REBAC_ADMINISTRATORS=issuer.url + "|manager")
        if args.engine == "protected" and args.control_grants == "restricted" and not environment:
            env.update(
                RLS_PV_MANAGER_DSN=cluster.dsn(axis, "sm_manager"),
                RLS_PV_MANAGER_BINDING_KEY_FILE=str(cluster.work / "manager-key"),
            )
    path = args.output / f"service-{label}.log"
    with contextlib.ExitStack() as stack:
        pids = {} if pids is None else pids
        if args.engine == "protected" and args.recording == "audit":
            recorder_env, pids["recorder"] = stack.enter_context(
                recorder(args, cluster, axis, trust, label, env)
            )
            env.update(recorder_env)
        pids["api"] = stack.enter_context(
            running_service(args.bin_dir / binary, args.source, env, port, path)
        )
        yield port


def request(
    port, token, method="GET", path=PATH, body=None, headers=None, *, timeout=30,
    connection=None,
):
    conn = connection or http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        start = time.perf_counter_ns()
        request_headers = {"Authorization": "Bearer " + token, **(headers or {})}
        payload = body if isinstance(body, bytes) or body is None else json_bytes(body)
        if payload is not None:
            request_headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=request_headers)
        except BrokenPipeError:
            # Authorization can return a final HTTP response before the large body is sent.
            if payload is None:
                raise
        response = conn.getresponse()
        body = response.read()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        return response.status, body, elapsed, response.getheader("ETag")
    finally:
        if connection is None:
            conn.close()


def setup_viewer(port, issuer, identifier=MODEL):
    manager = issuer.token("manager")
    encoded = b64(identifier.encode())
    access = f"/submodels/{encoded}/$access"
    status, _, _, etag = request(port, manager, path=access)
    if status != 200 or not etag:
        raise RuntimeError(f"BENCH-GRANT-ACCESS cannot read fixture grants ({status})")
    owner = {
        "issuer": issuer.url,
        "relation": "owner",
        "subjectType": "user",
        "subject": "manager",
    }
    viewer = dict(owner, relation="viewer", subject="reader")
    status, _, _, tag = request(
        port,
        manager,
        "PUT",
        "/security/rebac/admin/owners/submodel/" + encoded,
        {"owners": [owner]},
        {"If-Match": etag},
    )
    if status != 200 or not tag:
        raise RuntimeError(f"BENCH-GRANT-OWNER cannot assign fixture owner ({status})")
    status, _, _, _ = request(
        port,
        manager,
        "PUT",
        access + "/grants",
        {"grants": [owner, viewer]},
        {"If-Match": tag},
    )
    if status != 200:
        raise RuntimeError(
            f"BENCH-GRANT-VIEWER cannot assign fixture viewer ({status})"
        )


def expected(masked, value):
    body = {"modelType": "Property", "idShort": PROPERTY, "valueType": "xs:string"}
    if not masked:
        body["value"] = value
    return body


@dataclass
class Read:
    method: str
    path: str
    body: dict | None
    want: object

    def send(self, port, token):
        return request(port, token, self.method, self.path, self.body)

    def verified(self, port, token):
        status, raw, elapsed, _ = self.send(port, token)
        if status != 200 or json.loads(raw) != self.want:
            raise RuntimeError(
                f"BENCH-HTTP-RESULT unexpected {self.method} status/body {status} {raw[:400]!r}"
            )
        return elapsed


def reference_read(point_path):
    keys = [{"type": "Submodel", "value": MODEL}]
    if point_path != ROOT_PATH + "/$reference":
        address = point_path.split("/")[-2].split(".")
        keys.extend(
            {"type": "SubmodelElementCollection", "value": key} for key in address[:-1]
        )
        keys.append({"type": "Property", "value": address[-1]})
    return Read("GET", point_path, None, {"type": "ModelReference", "keys": keys})


def check_reference_etag(port, actor, operation):
    status, _, _, etag = operation.send(port, actor)
    if status != 200 or not etag:
        raise RuntimeError(
            f"BENCH-REFERENCE-ETAG invalid initial status or ETag {status}"
        )
    status, raw, _, returned_etag = request(
        port, actor, path=operation.path, headers={"If-None-Match": etag}
    )
    if status != 304 or raw or returned_etag != etag:
        raise RuntimeError(f"BENCH-REFERENCE-IFNONE unexpected status or ETag {status}")
    return {"status": status, "etag": etag, "same_etag": True, "body_bytes": len(raw)}


def check_read_validator(port, token, read, encoded_size):
    # The ordinary conditional response writer streams representations above 16 MiB.
    if encoded_size < 16 << 20:
        return check_reference_etag(port, token, read)
    status, raw, _, tag = read.send(port, token)
    if status != 200 or tag or len(raw) <= 16 << 20 or json.loads(raw) != read.want:
        raise RuntimeError("BENCH-HTTP-LARGE-RESPONSE invalid streamed response or unexpected validator")
    return {"status": status, "etag": None, "body_bytes": len(raw)}


def target_read(
    operation,
    profile,
    axis,
    size,
    value,
    children,
    point_path,
    representation,
    suffix,
    named_objects=0,
    query_id_short=False,
    protected=False,
    needle=None,
):
    if operation == "root-metadata":
        want = {
            "modelType": "Submodel",
            "id": MODEL,
            "category": "RootCategory",
            "description": [{"language": "en", "text": "Benchmark root metadata"}],
        }
        if profile != "masked":
            want["idShort"] = "Model1"
        if profile == "supplemental-match-present":
            want["supplementalSemanticIds"] = [
                {
                    "type": "ExternalReference",
                    "keys": [{"type": "GlobalReference", "value": needle}],
                }
            ]
        return Read("GET", ROOT_PATH + "/$metadata", None, want)
    if representation == "path":
        if operation == "property":
            return Read("GET", point_path, None, [PROPERTY])
        labels = ["Collection"]
        if profile != "masked-collection-path" or not protected:
            labels.extend(
                sorted(f"Collection.Child{i}" for i in range(1, children + 1))
            )
        return Read("GET", COLLECTION_PATH + suffix, None, labels)
    if representation == "reference":
        return reference_read(point_path)
    if operation == "collection":
        if representation == "metadata":
            return Read(
                "GET",
                COLLECTION_PATH + suffix,
                None,
                {"modelType": "SubmodelElementCollection", "idShort": "Collection"},
            )
        if representation == "value":
            return Read(
                "GET",
                COLLECTION_PATH + suffix,
                None,
                {
                    f"Child{i}": value
                    for i in range(1, children + 1)
                    if not (profile == "masked" and i == 1)
                },
            )
        items = [
            dict(expected(profile == "masked" and i == 1, value), idShort=f"Child{i}")
            for i in range(1, children + 1)
        ]
        return Read(
            "GET",
            COLLECTION_PATH,
            None,
            {
                "modelType": "SubmodelElementCollection",
                "idShort": "Collection",
                "value": items,
            },
        )
    if operation == "property":
        if representation == "value":
            return Read(
                "GET", point_path, None, None if profile.startswith("masked") else value
            )
        return Read(
            "GET",
            point_path,
            None,
            expected(
                profile.startswith("masked") or representation == "metadata", value
            ),
        )
    identifiers = [f"urn:basyx:benchmark:model:{n}" for n in range(1, 4)]
    body = {
        "$select": "id",
        "$condition": {
            "$or": [
                {"$eq": [{"$field": "$sm#id"}, {"$strVal": identifier}]}
                for identifier in identifiers
            ]
        },
    }
    if query_id_short:
        body["$condition"] = {
            "$and": [
                body["$condition"],
                {"$eq": [{"$field": "$sm#idShort"}, {"$strVal": "Model1"}]},
            ]
        }
    single_match = (
        query_id_short
        or named_objects
        or axis == "width"
        or profile in ("conditional", "viewer")
    )
    eligible = identifiers[:1] if single_match else identifiers[:size]
    path = QUERY + "?limit=2"
    metadata = {"resultType": "Identifier"}
    if operation == "query-next":
        path += "&cursor=" + b64(identifiers[2].encode())
        result = eligible[2:]
    else:
        result = eligible[:2]
        if len(eligible) > 2:
            metadata["cursor"] = b64(eligible[2].encode())
    return Read("POST", path, body, {"paging_metadata": metadata, "result": result})


def timings(port, token, read, concurrency, samples, warmups_per_client, *, replicas=()):
    ports = (port, *replicas)

    def verified(index):
        return read.verified(ports[index % len(ports)], token)

    with ThreadPoolExecutor(max_workers=concurrency) as workers:
        if warmups_per_client:
            list(
                workers.map(
                    verified, range(max(concurrency, len(ports)) * warmups_per_client)
                )
            )
        start = time.perf_counter()
        durations = list(workers.map(verified, range(samples)))
        seconds = time.perf_counter() - start
    measured = timing_summary(durations, seconds, concurrency)
    measured["replica_samples"] = [
        len(range(index, samples, len(ports))) for index in range(len(ports))
    ]
    return measured


def timing_summary(durations, seconds, concurrency):
    ordered = sorted(durations)
    percentiles = {
        f"p{p}_ms": ordered[math.ceil(p * len(ordered) / 100) - 1] for p in (50, 95, 99)
    }
    return dict(
        samples=len(durations),
        concurrency=concurrency,
        requests_per_second=len(durations) / seconds,
        total_seconds=seconds,
        durations_ms=durations,
        **percentiles,
    )


def collect_plans(cluster, axis, enabled, engine, *, nested=True, node_timing=False):
    with cluster.connect(axis) as conn:
        # 'width' and 'roots' are the only DBs created in this new cluster.
        role = (
            f"ALTER DATABASE {axis}"
            if engine in ("prototype", "protected")
            else f"ALTER ROLE {'sm_runtime' if engine == 'migrated' else 'bench'} IN DATABASE {axis}"
        )
        if not enabled:
            conn.run(role + " RESET ALL")
            return
        for key, value in [
            ("session_preload_libraries", "auto_explain"),
            ("auto_explain.log_min_duration", "0"),
            ("auto_explain.log_format", "json"),
            ("auto_explain.log_analyze", "on"),
            ("auto_explain.log_timing", "on" if node_timing else "off"),
            ("auto_explain.log_buffers", "on"),
            ("auto_explain.log_wal", "on"),
        ]:
            conn.run(f"{role} SET {key} TO '{value}'")
        if engine == "protected":
            conn.run(f"{role} SET auto_explain.log_nested_statements TO '{'on' if nested else 'off'}'")
            conn.run(f"{role} SET auto_explain.log_parameter_max_length TO '0'")


def logged_plans(log):
    header = re.compile(rb"^([^@\s]+)@[^\n]*?duration:\s*([\d.]+) ms\s+plan:\s*$")
    decoder = json.JSONDecoder()
    match, lines = None, []
    for line in log:
        entry = header.match(line)
        if entry:
            if match:
                yield match, decoder.raw_decode(b"".join(lines).decode().lstrip())[0]
            match, lines = entry, []
        elif match:
            lines.append(line)
    if match:
        yield match, decoder.raw_decode(b"".join(lines).decode().lstrip())[0]


def extract_plans(path, offset, compact_constraints=False):
    plans, constraints = [], {}
    with path.open("rb") as log:
        log.seek(offset)
        for header, plan in logged_plans(log):
            role, elapsed = header.group(1).decode(), float(header.group(2))
            query = plan.get("Query Text", "")
            if (
                compact_constraints
                and query.startswith("SELECT 1 FROM ONLY ")
                and " FOR KEY SHARE OF " in query
            ):
                key = (role, hashlib.sha256(json_bytes(plan)).digest())
                if key in constraints:
                    prior = constraints[key]
                    prior["Executions"] += 1
                    prior["Total Statement Duration ms"] += elapsed
                    continue
                constraints[key] = plan
                plan["Executions"] = 1
                plan["Total Statement Duration ms"] = elapsed
            plan["Session User"] = role
            plan["Statement Duration ms"] = elapsed
            plans.append(plan)
    if not plans:
        raise RuntimeError(
            "BENCH-PLAN-MISSING no auto_explain statement plans were captured"
        )
    return plans


def verify_protected_operation(plans, operation, recording):
    role, function = "sm_protected", "read_property"
    if operation.startswith("query-"):
        function = "query_submodel_ids"
    elif operation == "root-reference":
        function = "read_submodel_reference"
    elif operation == "root-metadata":
        function = "read_submodel_metadata"
    elif operation == "element-path":
        function = "read_element_paths"
    elif operation == "collection":
        function = "read_collection"
    elif operation in ("patch", "create"):
        role = "sm_recorder" if recording == "audit" else "sm_protected_writer"
        function = (
            "patch_property_scalar_value" if operation == "patch" else "create_submodel"
        )
    functions = (
        [function, "recorder_append_snapshot"] if recording == "audit" else [function]
    )
    for name in functions:
        compatible = {
            "read_property": ("read_property", "read_element"),
            "read_collection": ("read_collection", "read_element"),
            "patch_property_scalar_value": ("patch_property_scalar_value", "patch_string_property"),
        }.get(name, (name,))
        if not any(
            p["Session User"] == role
            and any(
                f"basyx_enforcement.{n}(" in p["Query Text"].replace('"', "").lower()
                for n in compatible
            )
            for p in plans
        ):
            raise RuntimeError(f"BENCH-PLAN-PROTECTED missing {name} call by {role}")


BUSINESS_RELATIONS = {
    "submodel",
    "submodel_element",
    "submodel_payload",
    "submodel_element_payload",
    "property_element",
    "property_element_payload",
    "property_value_lookup",
    "language_value_lookup",
    "submodel_supplemental_semantic_id_reference",
    "submodel_supplemental_semantic_id_reference_key",
}


def costly_scans(
    plans, tables, maximum=128, roles=("sm_protected", "sm_protected_writer")
):
    nodes = [p["Plan"] for p in plans if p["Session User"] in roles]
    costly = []
    while nodes:
        node = nodes.pop()
        nodes.extend(node.get("Plans", []))
        rows_per_loop = sum(
            node.get(key, 0)
            for key in (
                "Actual Rows",
                "Rows Removed by Filter",
                "Rows Removed by Index Recheck",
            )
        )
        rows = rows_per_loop * node.get("Actual Loops", 0)
        if node.get("Relation Name") in tables and rows > maximum:
            costly.append(
                {
                    "relation": node["Relation Name"],
                    "node": node["Node Type"],
                    "rows": rows,
                }
            )
    return costly


def root_metadata_plan(plans):
    payload = costly_scans(plans, {"submodel_payload"}, maximum=0)
    children = costly_scans(
        plans,
        {
            "submodel_element",
            "submodel_element_payload",
            "property_element",
            "property_element_payload",
        },
        maximum=0,
    )
    if not payload or children:
        raise RuntimeError(
            f"BENCH-ROOTMETADATA-PLAN unexpected root or child visits {payload!r} {children!r}"
        )
    return {"root_payload": payload, "child_rows": 0}


def trace_operation(args, port, actor, operation, log_path, profile):
    def capture():
        offset = log_path.stat().st_size
        operation.verified(port, actor)
        return extract_plans(
            log_path, offset, compact_constraints=args.operation == "create"
        )

    plans = capture()
    result = {"plans": plans}
    if args.engine == "protected":
        name = (
            "root-reference" if args.reference_target == "submodel" else args.operation
        )
        if args.representation == "path":
            name = "element-path"
        verify_protected_operation(plans, name, args.recording)
        warm = capture()
        verify_protected_operation(warm, name, args.recording)
        result["reused_connection_plans"] = warm
        if args.operation == "root-metadata":
            result["root_metadata_projection"] = root_metadata_plan(warm)
        if (
            args.operation.startswith("query-")
            or args.operation == "root-metadata"
            or (
                args.operation == "property"
                and (
                    profile in ("visible", "masked")
                    or profile.endswith(("missing-value", "late-present-value"))
                    or profile.startswith("supplemental-")
                )
            )
        ):
            result["unrelated_business_scans"] = costly_scans(warm, BUSINESS_RELATIONS)
        if args.operation == "collection":
            max_rows = (
                128
                if profile == "masked-collection-path"
                else max(128, args.collection_children + 1)
            )
            result["unrelated_business_scans"] = costly_scans(
                warm, BUSINESS_RELATIONS, max_rows
            )
        result["unrelated_policy_scans"] = costly_scans(
            warm, {"compiled_rule", "property_rule"}
        )
    if args.trace_concurrency:
        offset = log_path.stat().st_size
        with ThreadPoolExecutor(max_workers=args.trace_concurrency) as workers:
            list(
                workers.map(
                    lambda _: operation.verified(port, actor),
                    range(args.trace_concurrency),
                )
            )
        burst = extract_plans(log_path, offset)
        result["connection_burst"] = {
            "requests": args.trace_concurrency,
            "logged_statements": len(burst),
            "capability_checks": [
                {
                    "role": p["Session User"],
                    "statement_ms": p["Statement Duration ms"],
                    "function": fn,
                }
                for p in burst
                for fn in re.findall(
                    r"^SELECT basyx_enforcement\.([a-z_]+_safe)\(",
                    p["Query Text"].replace('"', "").lstrip(),
                    re.IGNORECASE,
                )
            ],
        }
    return result


def verify_denied(args, port, token, operation, profile):
    status, raw, _, _ = operation.send(port, token)
    if args.operation.startswith("query-") and profile == "viewer":
        empty = {"paging_metadata": {"resultType": "Identifier"}, "result": []}
        if status != 200 or json.loads(raw) != empty:
            raise RuntimeError(
                f"BENCH-QUERY-DENIED expected an empty identifier page, got {status} {raw[:400]!r}"
            )
        return status
    expected_status = 404 if args.engine == "prototype" else 403
    if status != expected_status:
        raise RuntimeError(
            f"BENCH-HTTP-DENIED expected {expected_status}, got {status}"
        )
    if args.operation in ("patch", "create"):
        operation.check_denied()
    return status


def check_hidden_cursor(port, token, operation, engine):
    empty = {"paging_metadata": {"resultType": "Identifier"}, "result": []}
    outcomes = {}
    for label, cursor in (
        ("hidden", "urn:basyx:benchmark:model:2"),
        ("missing", "urn:basyx:benchmark:model:missing"),
    ):
        path = QUERY + "?limit=2&cursor=" + b64(cursor.encode())
        status, raw, _, _ = request(port, token, "POST", path, operation.body)
        body = json.loads(raw)
        if status != 200 or (engine == "protected" and body != empty):
            raise RuntimeError(
                f"BENCH-QUERY-CURSOR unexpected {label} cursor response {status} {raw[:300]!r}"
            )
        outcomes[label] = body
    return outcomes


def first_requests(args, cluster, axis, issuer, rules, label, rebac, actor, operation):
    monitored = cluster.install_cache_probe(axis)
    observations = []
    previous = cluster.cache_state(axis, monitored)["postmaster_started"]
    for index in range(args.restart_samples):
        start = time.monotonic()
        cluster.restart()
        restarted = cluster.cache_state(axis, monitored)
        if restarted["postmaster_started"] == previous:
            raise RuntimeError(
                "BENCH-COLD-RESTART expected a new disposable postmaster"
            )
        previous = restarted["postmaster_started"]
        elapsed = time.monotonic() - start
        service_start = time.monotonic()
        with service(
            args, cluster, axis, issuer, rules, f"{label}-cold-{index}", rebac
        ) as port:
            service_seconds = time.monotonic() - service_start
            before = cluster.cache_state(axis, monitored)
            duration = operation.verified(port, actor)
            after = cluster.cache_state(axis, monitored)
        observations.append(
            {
                "restart_seconds": elapsed,
                "service_start_seconds": service_seconds,
                "after_restart": restarted,
                "before_request": before,
                "after_request": after,
                "request_ms": duration,
            }
        )
    return observations


def prepare_read_companion(args, cluster, axis, issuer, rules, label, rebac, identifier=MODEL):
    follower = args.engine == "protected" and args.controller_mode == "follower"
    manage_relationships = rebac and args.service_executable == "aasenvironmentservice"
    if not follower and not manage_relationships:
        return
    with service(
        args,
        cluster,
        axis,
        issuer,
        rules,
        label + "-publisher",
        manage_relationships,
        control_login="sm_policy_publisher" if follower else "sm_runtime",
        executable="submodelrepositoryservice",
    ) as port:
        if manage_relationships:
            setup_viewer(port, issuer, identifier)


def target_property_path(args, axis, size, profile):
    if args.reference_target == "submodel":
        return ROOT_PATH
    point_path = PATH.rsplit("/", 1)[0] + "/" + args.reference_target
    if axis == "roots" and profile.endswith("late-present-value"):
        last_root = MODEL.rsplit(":", 1)[0] + ":" + str(size)
        point_path = (
            f"/submodels/{b64(last_root.encode())}/submodel-elements/{PROPERTY}"
        )
    return point_path


def predicate_needle(args, axis, size, profile):
    needle = args.predicate_needle
    if profile in ("supplemental-absent", "supplemental-match-absent"):
        needle = "outside-only"
    elif profile in ("supplemental-present", "supplemental-match-present"):
        last = size if axis == "width" else size + 1 if args.supplemental_skew else 1
        needle = f"scope-key-{last}"
    return needle


def measure(args, cluster, axis, size, issuer, profile, count, value):
    label = f"{axis}-{size}-{profile}-{count}"
    masked = profile.startswith("masked")
    creator = profile in CREATOR_PROFILES
    rebac = profile in ("viewer", "overlap") or creator
    point_path = target_property_path(args, axis, size, profile)
    suffix = "" if args.representation == "normal" else "/$" + args.representation
    if args.operation == "property":
        point_path += suffix
    needle = predicate_needle(args, axis, size, profile)
    rules = policy(
        profile,
        count,
        args.operation,
        needle,
        point_path,
        suffix,
        args.named_objects,
        args.named_object_kind,
    )
    if args.operation == "patch":
        operation = StringPatch(request, PATH, label, cluster, axis, args.recording)
    elif args.operation == "create":
        operation = SubmodelCreate(
            request,
            label,
            cluster,
            axis,
            args.create_properties,
            args.create_shape,
            creator_issuer=issuer.url if creator else None,
            scoped=args.engine == "protected",
        )
    else:
        operation = target_read(
            args.operation,
            profile,
            axis,
            size,
            value,
            args.collection_children,
            point_path,
            args.representation,
            suffix,
            args.named_objects,
            args.query_id_short,
            args.engine == "protected",
            needle,
        )
    reader = issuer.token(
        profile if args.engine == "prototype" else "reader",
        groups=["contributors"] if creator else None,
    )
    result = {
        "axis": axis,
        "size": size,
        "masked": masked,
        "profile": profile,
        "operation": args.operation,
        "rules": count,
        "policy_sha256": hashlib.sha256(json_bytes(rules)).hexdigest(),
        "response_sha256": hashlib.sha256(json_bytes(operation.want)).hexdigest(),
    }
    if args.named_objects:
        result["named_objects_per_rule"] = args.named_objects
        result["named_object_kind"] = args.named_object_kind
    if args.query_id_short:
        result["query_id_short"] = "Model1"
    if args.engine == "prototype":
        result.pop("policy_sha256")
        result["policy_kind"] = "fixed tenant/plant/clearance prototype SQL"
    prepare_read_companion(args, cluster, axis, issuer, rules, label, rebac)
    with service(args, cluster, axis, issuer, rules, label, rebac) as port:
        if rebac and not creator and args.service_executable != "aasenvironmentservice":
            setup_viewer(port, issuer)
        result["denied_status"] = verify_denied(
            args, port, issuer.token("ungranted"), operation, profile
        )
        if (
            args.operation.startswith("query-")
            and axis == "roots"
            and size >= 2
            and (
                args.query_id_short
                or args.named_objects
                or profile in ("conditional", "viewer")
            )
        ):
            result["cursor_controls"] = check_hidden_cursor(
                port, reader, operation, args.engine
            )
        for _ in range(args.warmups):
            operation.verified(port, reader)
        result["runs"] = []
        for concurrency in args.concurrency:
            run = timings(port, reader, operation, concurrency, args.samples, args.parallel_warmups)
            if args.operation == "patch":
                run["committed"] = operation.check_committed()
            result["runs"].append(run)
        if args.operation == "patch":
            result["committed"] = result["runs"][-1]["committed"]
            operation = StringPatch(request, PATH, label + "-diagnostic", cluster, axis, args.recording)
        if (
            args.representation in ("path", "reference")
            or args.operation == "root-metadata"
        ):
            result["conditional_get"] = check_reference_etag(port, reader, operation)
        if args.operation == "create":
            result["duplicates"] = operation.check_duplicates(
                port, reader, issuer.token("ungranted")
            )
    if args.resource_requests:
        pids = {}
        with service(
            args, cluster, axis, issuer, rules, label + "-resources", rebac, pids
        ) as port:
            result["process_resources"] = observe_processes(
                pids, args.resource_requests, lambda: operation.verified(port, reader)
            )
    if args.restart_samples:
        result["first_requests"] = first_requests(
            args, cluster, axis, issuer, rules, label, rebac, reader, operation
        )
    collect_plans(cluster, axis, True, args.engine)
    try:
        with service(
            args, cluster, axis, issuer, rules, label + "-plans", rebac
        ) as port:
            result.update(
                trace_operation(args, port, reader, operation, cluster.log, profile)
            )
    finally:
        collect_plans(cluster, axis, False, args.engine)
    if args.operation == "patch":
        result["diagnostic_committed"] = operation.check_committed()
    elif args.operation == "create":
        result["committed"] = operation.check_committed()
    return result


def write_json(path, value):
    pending = path.with_suffix(".pending")
    with pending.open("w", encoding="utf-8") as report:
        json.dump(value, report, indent=2)
        report.write("\n")
    pending.replace(path)


def file_hash(path):
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()


def archive_harness(output):
    sources = sorted(Path(__file__).parent.glob("*.py"))
    hashes = {path.name: file_hash(path) for path in sources}
    archive = output / "harness.tgz"
    with tarfile.open(archive, "w:gz") as bundle:
        for path in sources:
            bundle.add(path, arcname=path.name, recursive=False)
    return {
        "inputs_sha256": hashlib.sha256(json_bytes(hashes)).hexdigest(),
        "files": hashes,
        "archive_sha256": file_hash(archive),
    }


def fixture_value(args):
    target_value = VALUE if args.value_bytes == len(VALUE) else "x" * args.value_bytes
    if args.value_pattern == "seeded":
        raw = random.Random(20261127).randbytes((args.value_bytes * 3 + 3) // 4)
        target_value = base64.b64encode(raw).decode()[: args.value_bytes]
    return target_value


def initial_report(args, target_value):
    return {
        "revision": args.revision,
        "harness": archive_harness(args.output),
        "engine": args.engine,
        "started_utc": datetime.now(UTC).isoformat(),
        "value_bytes": len(target_value),
        "properties_per_root": args.properties_per_root,
        "recording": args.recording,
        "representation": args.representation,
        "reference_target": args.reference_target
        if args.representation == "reference"
        else None,
        "restart_samples": args.restart_samples,
        "resource_requests": args.resource_requests,
        "parallel_warmups": args.parallel_warmups,
        "trace_concurrency": args.trace_concurrency,
        "controller_mode": args.controller_mode if args.engine == "protected" else None,
        "control_grants": args.control_grants
        if args.engine in ("protected", "migrated")
        else None,
        "supplemental_skew": args.supplemental_skew,
        "extra_target_properties": args.extra_target_properties,
        "collection_children": args.collection_children
        if args.operation == "collection"
        or args.reference_target == "Collection.Child1"
        else 0,
        "target_value_sha256": hashlib.sha256(target_value.encode()).hexdigest(),
        "create_shape": args.create_shape if args.operation == "create" else None,
        "create_properties": args.create_properties
        if args.operation == "create"
        else 0,
        "platform": platform.platform(),
        "cpu": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "binaries": {
            name: file_hash(args.bin_dir / name)
            for name in (
                ["basyxconfigurationservice", args.service_executable]
                + (
                    ["submodelrepositoryservice"]
                    if args.service_executable == "aasenvironmentservice"
                    else []
                )
                + (
                    ["policyrecorder"]
                    if args.engine == "protected" and args.recording == "audit"
                    else []
                )
            )
        },
        "schema_sha256": file_hash(args.source / "database/base.sql"),
        "samples": args.samples,
        "warmups": args.warmups,
        "workloads": [],
        "complete": False,
    }


def measure_axis(args, cluster, axis, sizes, target_value, issuer, report, result_path):
    if args.engine != "prototype":
        provision(cluster, axis, args)
    previous = 0
    for size in sizes:
        rows = grow(
            cluster,
            axis,
            previous,
            size,
            target_value,
            args.properties_per_root,
            report["collection_children"],
            args.extra_target_properties,
        )
        if any(p.startswith("supplemental-") for p in args.policies):
            rows["supplemental_keys"] = grow_supplemental_keys(
                cluster, axis, previous, size, args.supplemental_skew
            )
        if args.operation == "root-metadata" and previous == 0:
            with cluster.connect(axis) as owner:
                owner.run(
                    "UPDATE submodel SET category='RootCategory' WHERE submodel_identifier=:id",
                    id=MODEL,
                )
                owner.run(
                    """UPDATE submodel_payload p SET description_payload='[{"language":"en","text":"Benchmark root metadata"}]'
                              FROM submodel s WHERE s.id=p.submodel_id AND s.submodel_identifier=:id""",
                    id=MODEL,
                )
        if args.engine in ("migrated", "protected") and previous == 0:
            start = time.perf_counter()
            migration = migrate(cluster, axis, args, issuer.url)
            migration_key = f"{axis}-{size}" if args.recording == "audit" else axis
            report.setdefault("migrations", {})[migration_key] = {
                "elapsed_seconds": time.perf_counter() - start,
                "seeded_rows": rows,
                **migration,
            }
        if previous == 0 and CREATOR_PROFILES.intersection(args.policies):
            seed_creator_group(cluster, axis, issuer.url, args.engine == "protected")
        if args.engine == "prototype":
            prototype.register(cluster, axis, issuer)
        previous = size
        for count, profile in product(args.rules, args.policies):
            case = measure(
                args, cluster, axis, size, issuer, profile, count, target_value
            )
            case["row_counts"] = rows
            report["workloads"].append(case)
            write_json(result_path, report)
            print(
                axis,
                size,
                count,
                profile,
                f"p95(c={args.concurrency[0]})={case['runs'][0]['p95_ms']:.3f}ms",
                flush=True,
            )


def measure_cluster(args, axes, target_value, issuer, report, result_path):
    with tempfile.TemporaryDirectory(prefix="basyx-eb-", dir="/tmp") as temp:
        cluster = Cluster(Path(temp), args.postgres_bin)
        with cluster.running():
            report.update(cluster.environment)
            if args.engine == "prototype":
                prototype.provision_logins(cluster)
                prototype.prepare_databases(cluster, args)
            elif args.engine in ("migrated", "protected"):
                provision_runtime(
                    cluster,
                    args.engine == "protected",
                    args.operation in ("patch", "create") and args.recording == "off",
                    args.recording == "audit",
                    args.control_grants == "restricted"
                    and bool(
                        set(args.policies) & ({"viewer", "overlap"} | CREATOR_PROFILES)
                    ),
                    args.controller_mode == "follower",
                )
            for axis, sizes in axes:
                measure_axis(
                    args,
                    cluster,
                    axis,
                    sizes,
                    target_value,
                    issuer,
                    report,
                    result_path,
                )


def main():
    args = arguments()
    args.output.mkdir(parents=True, exist_ok=False)
    target_value = fixture_value(args)
    report = initial_report(args, target_value)
    result_path = args.output / "results.json"
    write_json(result_path, report)
    try:
        axes = [("width", args.widths), ("roots", args.roots)]
        groups = (
            [[(axis, [size])] for axis, sizes in axes for size in sizes]
            if args.recording == "audit"
            else [axes]
        )
        with Issuer().running() as issuer:
            for group in groups:
                measure_cluster(args, group, target_value, issuer, report, result_path)
        report["complete"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        report["finished_utc"] = datetime.now(UTC).isoformat()
        write_json(result_path, report)


if __name__ == "__main__":
    main()
