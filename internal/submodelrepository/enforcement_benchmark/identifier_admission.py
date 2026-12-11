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

"""Compare the five public finite identifier queries on adjacent service processes."""

import argparse
import contextlib
import hashlib
import itertools
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace

import concept_description_identifiers as concepts
from fixture import Cluster, MODEL, VALUE, grow, migrate, provision, provision_runtime
from identifier_benchmark import equals, identifier_page
from identity import Issuer
from run import prepare_read_companion, request, service, timings
from shell_benchmark import read_rule
import shell_descriptor_identifiers as shell_descriptors
import shell_identifier_page as shells
import submodel_descriptor_identifiers as submodel_descriptors


def seed_submodels(cluster, axis, size):
    grow(cluster, axis, 0, size, VALUE, 1, 0, 0)


FAMILIES = {
    "submodels": ("$sm", MODEL, seed_submodels),
    "shells": ("$aas", shells.TARGET, shells.seed),
    "shell-descriptors": ("$aasdesc", shell_descriptors.TARGET, shell_descriptors.seed),
    "submodel-descriptors": (
        "$smdesc",
        submodel_descriptors.IDENTIFIER,
        submodel_descriptors.seed,
    ),
    "concept-descriptions": ("$cd", concepts.TARGET, concepts.seed),
}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "guarded", "candidate"):
        for suffix in ("source", "bin"):
            parser.add_argument("--" + name + "-" + suffix, type=Path, required=True)
    parser.add_argument("--reference-engine", choices=["legacy", "protected"], default="legacy")
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--families", nargs="+", choices=FAMILIES, default=list(FAMILIES))
    parser.add_argument("--axis", choices=["roots", "width"], default="roots")
    parser.add_argument("--size", type=int, default=8)
    parser.add_argument("--rules", type=int, nargs="+", default=[1, 1000])
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 8])
    parser.add_argument("--samples", type=int, default=48)
    args = parser.parse_args()
    if args.size < 4 or min(args.rules) < 1 or min(args.concurrency) < 1 or args.samples < max(args.concurrency):
        parser.error("size must reach four and each positive concurrency must fit the sample count")
    return args


def policy(route, field, target, count):
    rules = []
    for index in range(count):
        subject = "reader" if index == count - 1 else f"unrelated-{index}"
        rule = read_rule(subject, route)
        rule["FORMULA"] = {"$and": [rule["FORMULA"], equals(field, target)]}
        rules.append(rule)
    return {"AllAccessPermissionRules": {"rules": rules}}


def fingerprints(source, binaries):
    files = [source / "go.mod", *sorted((source / "database/patches").glob("*.sql"))]
    files.extend(binaries / name for name in ("aasenvironmentservice", "basyxconfigurationservice", "submodelrepositoryservice"))
    result = {}
    for path in files:
        with path.open("rb") as stream:
            result[path.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def start_database(stack, options, name, issuer, seed, folder):
    engine = options.reference_engine if name == "reference" else "protected"
    config = SimpleNamespace(
        source=getattr(options, name + "_source").resolve(),
        bin_dir=getattr(options, name + "_bin").resolve(),
        output=folder / name,
        engine=engine,
        operation="finite-identifier-admission",
        control_grants="restricted",
        controller_mode="follower",
        recording="off",
        service_executable="aasenvironmentservice",
    )
    config.output.mkdir()
    temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="basyx-id-query-")))
    cluster = stack.enter_context(Cluster(temp, options.postgres_bin).running())
    if engine == "protected":
        provision_runtime(cluster, True, False, False, False, True)
    provision(cluster, options.axis, config)
    seed(cluster, options.axis, options.size)
    if engine == "protected":
        migrate(cluster, options.axis, config, issuer.url)
    return config, cluster


def measure_blocks(options, issuer, case, ports):
    token = issuer.token("reader")
    for concurrency in options.concurrency:
        for index, order in enumerate(itertools.permutations(ports), start=1):
            start_wall = time.time()
            start_steady = time.monotonic()
            reads = {
                name: timings(ports[name], token, case, concurrency, options.samples, 1)
                for name in order
            }
            drift = abs((time.time() - start_wall) - (time.monotonic() - start_steady))
            if drift > 1:
                raise RuntimeError(f"BENCH-IDQUERY-CLOCK host clock changed in block {index}")
            yield {"block": index, "order": order, "concurrency": concurrency, "reads": reads, "wall_drift": drift}


def measure_policy(options, issuer, databases, case, rules, count):
    with contextlib.ExitStack() as servers:
        ports = {}
        for name, (config, cluster) in databases.items():
            label = str(count)
            prepare_read_companion(config, cluster, options.axis, issuer, rules, label, False)
            if config.engine == "protected":
                with cluster.connect(options.axis) as owner:
                    stored = owner.run(
                        """SELECT count(*) FROM basyx_enforcement.compiled_rule r
                           JOIN abac_policy_versions v USING(version_id)
                           WHERE v.status='active' AND r.scope_name=v.service_scope"""
                    )[0][0]
                if stored != count:
                    raise RuntimeError(f"BENCH-IDQUERY-POLICY expected {count} active rules, got {stored}")
            port = servers.enter_context(service(config, cluster, options.axis, issuer, rules, label, False))
            if request(port, issuer.token("ungranted"), case.method, case.path, case.body)[0] != 403:
                raise RuntimeError("BENCH-IDQUERY-ACTOR ungranted caller must receive 403")
            token = issuer.token("reader")
            for _ in range(10):
                case.verified(port, token)
            ports[name] = port
        return [dict(rules=count, **block) for block in measure_blocks(options, issuer, case, ports)]


def run(options):
    options.output.mkdir(parents=True, exist_ok=False)
    for family in options.families:
        root, target, seed = FAMILIES[family]
        folder = options.output / family
        folder.mkdir()
        route = "/query/" + family
        case = identifier_page(route, root, [target], [target])
        report = {"route": case.path, "axis": options.axis, "size": options.size, "expected": case.want, "blocks": []}
        with contextlib.ExitStack() as stack:
            issuer = stack.enter_context(Issuer().running())
            databases = {
                name: start_database(stack, options, name, issuer, seed, folder)
                for name in ("reference", "guarded", "candidate")
            }
            report["sources"] = {name: fingerprints(config.source, config.bin_dir) for name, (config, _) in databases.items()}
            for count in options.rules:
                rules = policy(route, root + "#id", target, count)
                report["blocks"].extend(measure_policy(options, issuer, databases, case, rules, count))
                (folder / "results.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    run(arguments())
