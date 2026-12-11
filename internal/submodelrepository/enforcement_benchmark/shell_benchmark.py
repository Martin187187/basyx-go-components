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
import pathlib
import platform
import tempfile

import fixture
import run as benchmark_http
from fixture import Cluster, migrate, provision, provision_runtime
from identity import Issuer

TARGET = "urn:benchmark:page-shell"


def arguments(
    operation,
    profiles=(),
    description="Measure ordinary AAS Environment Shell reads on a disposable PostgreSQL database.",
    configure=None,
    multiple_sizes=False,
):
    parser = argparse.ArgumentParser(description=description)
    for name in ("source", "bin-dir", "postgres-bin", "output"):
        parser.add_argument("--" + name, type=pathlib.Path, required=True)
    parser.add_argument("--engine", choices=("legacy", "protected"), required=True)
    parser.add_argument("--revision")
    parser.add_argument("--axis", nargs="+", choices=("roots", "width"), default=["roots", "width"])
    if multiple_sizes:
        parser.add_argument("--size", "--sizes", dest="sizes", type=int, nargs="+", default=[120001])
    else:
        parser.add_argument("--size", type=int, default=120001)
    parser.add_argument("--samples", type=int, default=24)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 8])
    if profiles:
        parser.add_argument("--profile", nargs="+", choices=profiles, default=profiles)
    if configure is not None:
        configure(parser)
    args = parser.parse_args()
    if multiple_sizes:
        if min(args.sizes) < 4 or len(set(args.sizes)) != len(args.sizes):
            parser.error("supply distinct fixture sizes of at least four")
        args.size = args.sizes[0]
    if args.size < 4 or args.samples < 1 or min(args.concurrency) < 1:
        parser.error("size must be at least four and samples and concurrency must be positive")
    args.source = args.source.resolve()
    args.bin_dir = args.bin_dir.resolve()
    args.output = args.output.resolve()
    args.postgres_bin = args.postgres_bin.resolve()
    args.recording = "off"
    args.operation = operation
    args.control_grants = "restricted"
    args.controller_mode = "follower"
    args.service_executable = "aasenvironmentservice"
    return args


def read_rule(actor, path):
    return {
        "ACL": {"ATTRIBUTES": [{"CLAIM": "sub"}], "RIGHTS": ["READ"], "ACCESS": "ALLOW"},
        "OBJECTS": [{"ROUTE": path}],
        "FORMULA": {"$eq": [{"$attribute": {"CLAIM": "sub"}}, {"$strVal": actor}]},
    }


def seed_shells(conn, roots):
    conn.run(
        """INSERT INTO aas(id,aas_id,id_short)
           SELECT n, CASE WHEN n=:roots THEN CAST(:id AS text)
                     ELSE 'urn:benchmark:other:'||n END, 'Shell'||n
           FROM generate_series(1,CAST(:roots AS integer)) n""",
        roots=roots, id=TARGET,
    )
    conn.run("INSERT INTO aas_payload(aas_id) SELECT id FROM aas")
    conn.run(
        """INSERT INTO asset_information(asset_information_id,asset_kind,global_asset_id)
           SELECT id,1,'urn:benchmark:asset:'||id FROM aas"""
    )
    conn.run(
        "INSERT INTO resource_revision(kind,identifier,revision) VALUES ('aas',:id,1)",
        id=TARGET,
    )


def check_grants(cluster, axis, relations):
    with cluster.connect(axis) as conn:
        for actor in ("sm_runtime", "sm_protected"):
            count = conn.run(
                """SELECT count(*) FROM unnest(CAST(:relations AS text[])) t
                   WHERE has_any_column_privilege(:actor,'public.'||t,'SELECT')""",
                actor=actor, relations=["aas", "aas_payload", "resource_revision", *relations],
            )[0][0]
            if count:
                raise RuntimeError("BENCH-SHELL-ACL core-table access for " + actor)


def rows_examined(plans, relations):
    counts = dict.fromkeys(sorted(relations), 0)
    for plan in plans:
        nodes = [plan["Plan"]]
        while nodes:
            node = nodes.pop()
            nodes.extend(node.get("Plans", []))
            name = node.get("Relation Name")
            if name in counts:
                examined = sum(node.get(field, 0) for field in (
                    "Actual Rows", "Rows Removed by Filter", "Rows Removed by Index Recheck",
                ))
                counts[name] += int(examined * node["Actual Loops"])
    return counts


def run(args, runner, seed, evidence, dependencies=(), writer=False, manager=False, additional_scopes=()):
    args.output.mkdir(parents=True, exist_ok=False)
    report = {"engine": args.engine, "revision": args.revision, "fixed_policy": args.operation, "binaries": {},
              "platform": platform.platform(), "complete": False, "sources": {}, "rows": []}
    if getattr(args, "trace_db", False):
        report["qualification"] = "responses-and-plans"
    for path in (pathlib.Path(runner), *(pathlib.Path(runner).with_name(name) for name in dependencies), pathlib.Path(__file__), pathlib.Path(fixture.__file__),
                 pathlib.Path(benchmark_http.__file__), args.source / "go.mod", *sorted((args.source / "database" / "patches").glob("*.sql"))):
        with path.open("rb") as source:
            report["sources"][path.name] = hashlib.file_digest(source, "sha256").hexdigest()
    for name in dict.fromkeys(("basyxconfigurationservice", "aasenvironmentservice", "submodelrepositoryservice", args.service_executable)):
        with (args.bin_dir / name).open("rb") as binary:
            report["binaries"][name] = hashlib.file_digest(binary, "sha256").hexdigest()
    report["harness"] = {"inputs_sha256": {k: v for k, v in report["sources"].items() if k.endswith(".py")}}
    report["schema_sha256"] = {k: v for k, v in report["sources"].items() if k.endswith(".sql")}
    with (
        tempfile.TemporaryDirectory(prefix="basyx-shell-") as directory,
        Issuer().running() as issuer,
        Cluster(pathlib.Path(directory), args.postgres_bin).running() as cluster,
    ):
        report.update(cluster.environment)
        if args.engine == "protected":
            provision_runtime(cluster, True, writer, False, manager, True)
        for axis in args.axis:
            provision(cluster, axis, args)
            roots, width = seed(cluster, axis, args.size)
            if args.engine == "protected":
                migrate(cluster, axis, args, issuer.url, additional_scopes=additional_scopes)
            report["rows"].extend(evidence(args, cluster, axis, issuer, roots, width))
            report["complete"] = axis == args.axis[-1]
            (args.output / "results.json").write_text(json.dumps(report, indent=2))
    return report
