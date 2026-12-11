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
import itertools
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


def arguments():
    parser = argparse.ArgumentParser(
        description="Rotate two independent legacy controls and a protected candidate on one host."
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    for group in ("legacy", "candidate"):
        parser.add_argument(f"--{group}-source", type=Path, required=True)
        parser.add_argument(f"--{group}-bin", type=Path, required=True)
        parser.add_argument(f"--{group}-revision", required=True)
    parser.add_argument("--blocks", type=int, default=6)
    parser.add_argument(
        "--start-block", type=int, default=1,
        help="First block to run, retaining the original rotation order and block numbering",
    )
    parser.add_argument(
        "--clock-retries", type=int, default=2,
        help="Repeat a whole block when elapsed wall and monotonic clocks disagree",
    )
    parser.add_argument(
        "--workload-service",
        choices=(
            "submodel",
            "dpp",
            "dpp-patch",
            "bulk-create",
            "full-submodel-page",
            "named-element-write",
            "concept-document-query",
        ),
        default="submodel",
    )
    parser.add_argument(
        "workload",
        nargs=argparse.REMAINDER,
        help="place workload runner options after --",
    )
    args = parser.parse_args()
    workload = args.workload[1:] if args.workload[:1] == ["--"] else args.workload
    reserved = {
        "--output",
        "--postgres-bin",
        "--source",
        "--bin-dir",
        "--revision",
        "--engine",
        "--service-executable",
    }
    if not 1 <= args.start_block <= args.blocks or args.clock_retries < 0:
        parser.error("require 1 <= start-block <= blocks and a nonnegative clock retry count")
    if any(item.split("=", 1)[0] in reserved for item in workload):
        parser.error("supply only workload options after --")
    args.workload = ["--document-query", *workload] if args.workload_service == "concept-document-query" else workload
    return args


def run_logged(command, log, env):
    with log.open("xb") as stream:
        result = subprocess.run(
            command, stdout=stream, stderr=subprocess.STDOUT, env=env, check=False
        )
    if result.returncode:
        raise RuntimeError(
            f"BENCH-PAIRED-RUN failed with code {result.returncode}, see {log}"
        )


def measure_arm(command, path, block, attempt, group, env, host_samples):
    wall_start = time.time()
    start = time.monotonic()
    start_load = os.getloadavg() if hasattr(os, "getloadavg") else None
    failure = None
    try:
        run_logged(command, path.with_suffix(".log"), env)
    except RuntimeError as err:
        failure = err
    finally:
        elapsed = time.monotonic() - start
        wall_end = time.time()
        wall_elapsed = wall_end - wall_start
        clock_consistent = abs(wall_elapsed - elapsed) <= max(1, elapsed * 0.01)
        host_samples.append(
            {
                "block": block,
                "attempt": attempt,
                "group": group,
                "started_unix_seconds": wall_start,
                "finished_unix_seconds": wall_end,
                "elapsed_seconds": elapsed,
                "wall_seconds": wall_elapsed,
                "clock_consistent": clock_consistent,
                "load_average_before": start_load,
                "load_average_after": os.getloadavg() if start_load else None,
            }
        )
        (path.parent / "host.json").write_text(json.dumps(host_samples, indent=2) + "\n")
    if failure is not None and clock_consistent:
        raise failure
    return clock_consistent


def measure_block(args, runner, baseline, order, block, attempt, env, jobs, host_samples):
    destination = args.output.resolve()
    attempt_suffix = f"-retry{attempt}" if attempt else ""
    paths = {}
    for group in order:
        prefix = "candidate" if group == "candidate" else "legacy"
        path = destination / f"block{block}{attempt_suffix}-{group}"
        engine = "protected" if group == "candidate" else baseline
        command = [
            sys.executable,
            str(destination / "harness" / runner),
            "--engine",
            engine,
            "--postgres-bin",
            str(args.postgres_bin.resolve()),
            "--bin-dir",
            str(getattr(args, prefix + "_bin").resolve()),
            "--source",
            str(getattr(args, prefix + "_source").resolve()),
            "--revision",
            getattr(args, prefix + "_revision"),
            "--output",
            str(path),
            *args.workload,
        ]
        jobs.append(command)
        (destination / "commands.json").write_text(json.dumps(jobs, indent=2) + "\n")
        print(f"Starting block {block + 1} of {args.blocks}: {group}{attempt_suffix}", flush=True)
        if not measure_arm(command, path, block, attempt, group, env, host_samples):
            print(f"BENCH-PAIR-CLOCK discarded block {block + 1} attempt {attempt + 1}; see host.json", flush=True)
            return None
        paths[group] = str(path / "results.json")
    return paths


def main():
    args = arguments()
    destination = args.output.resolve()
    scripts = destination / "harness"
    destination.mkdir(parents=True, exist_ok=False)
    scripts.mkdir()
    for source in Path(__file__).parent.glob("*.py"):
        shutil.copyfile(source, scripts / source.name)
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    controls = ("control", "reference", "candidate")
    orders = list(itertools.permutations(controls))
    comparison = []
    jobs = []
    host_samples = []
    runner, baseline = {
        "submodel": ("run.py", "normal"),
        "dpp": ("dpp_search.py", "legacy"),
        "dpp-patch": ("dpp_patch.py", "legacy"),
        "bulk-create": ("bulk_create.py", "normal"),
        "full-submodel-page": ("submodel_full_list.py", "legacy"),
        "named-element-write": ("named_element_write.py", "legacy"),
        "concept-document-query": ("concept_collection.py", "legacy"),
    }[args.workload_service]
    for block in range(args.start_block - 1, args.blocks):
        order = orders[block % len(orders)]
        for attempt in range(args.clock_retries + 1):
            paths = measure_block(args, runner, baseline, order, block, attempt, env, jobs, host_samples)
            if paths is not None:
                comparison.extend(["--block", *(paths[group] for group in controls)])
                break
        else:
            raise RuntimeError(f"BENCH-PAIR-CLOCK block {block + 1} could not run with a consistent clock")
    run_logged(
        [
            sys.executable,
            str(scripts / "compare.py"),
            *comparison,
            "--output",
            str(destination / "comparison.json"),
        ],
        destination / "comparison.log",
        env,
    )


if __name__ == "__main__":
    main()
