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

"""Compare public CREATE costs at two input sizes, with a fresh seed for every arm."""

import argparse
import itertools
import os
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from create_cost import compare_sizes
from paired import run_logged
from run import positive_sizes, write_json


LEGACY_GROUPS = ("control", "reference")


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("legacy", "candidate", "previous"):
        parser.add_argument(
            "--" + name,
            nargs=3,
            metavar=("SOURCE", "BIN", "REVISION"),
            required=name != "previous",
        )
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sizes", type=positive_sizes, default=[1000, 100001])
    parser.add_argument("--blocks", type=int, default=6)
    parser.add_argument(
        "--clock-retries", type=int, default=2,
        help="Repeat a whole block when elapsed wall and monotonic clocks disagree",
    )
    parser.add_argument("--samples", type=int, default=2)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--seed-properties", type=int, default=10000)
    parser.add_argument("--request-timeout", type=int, default=30)
    parser.add_argument("--rules", type=int, default=1)
    parser.add_argument(
        "--policy",
        choices=("visible", "masked", "conditional", "creator", "creator-overlap"),
        default="masked",
    )
    parser.add_argument(
        "--shapes",
        choices=("flat", "collection"),
        nargs="+",
        default=["flat", "collection"],
    )
    args = parser.parse_args()
    if len(args.sizes) != 2 or args.sizes[0] >= args.sizes[1]:
        parser.error("--sizes needs two distinct sizes in increasing order")
    if (
        min(
            args.blocks,
            args.samples,
            args.seed_properties,
            args.request_timeout,
            args.rules,
        )
        < 1
    ):
        parser.error("counts and timeout must be positive")
    if args.clock_retries < 0:
        parser.error("--clock-retries must be nonnegative")
    if not 1 <= args.concurrency <= args.samples:
        parser.error("--concurrency must be positive and no greater than --samples")
    if len(set(args.shapes)) != len(args.shapes):
        parser.error("--shapes needs distinct shapes")
    return args


def arm_order(block, previous):
    orders = list(itertools.permutations((*LEGACY_GROUPS, "candidate")))
    groups = list(orders[block % len(orders)])
    if previous:
        groups.insert(groups.index("candidate") + block % 2, "previous")
    return groups


def arm_path(root, size, block, group):
    return root / f"size-{size}" / f"block{block}-{group}"


def arm_command(args, scripts, group, size, output):
    source, binaries, revision = (
        args.legacy if group in LEGACY_GROUPS else getattr(args, group)
    )
    return [
        sys.executable,
        str(scripts / "bulk_create.py"),
        "--engine",
        "normal" if group in LEGACY_GROUPS else "protected",
        "--source",
        str(Path(source).resolve()),
        "--bin-dir",
        str(Path(binaries).resolve()),
        "--revision",
        revision,
        "--postgres-bin",
        str(args.postgres_bin.resolve()),
        "--output",
        str(output),
        "--sizes",
        str(size),
        "--samples",
        str(args.samples),
        "--concurrency",
        str(args.concurrency),
        "--seed-properties",
        str(args.seed_properties),
        "--request-timeout",
        str(args.request_timeout),
        "--rules",
        str(args.rules),
        "--policy",
        args.policy,
        "--shapes",
        *args.shapes,
    ]


def run_arm(command, path, env, concurrency):
    started = time.time()
    monotonic_start = time.monotonic()
    initial_load = os.getloadavg() if hasattr(os, "getloadavg") else None
    failure = None
    try:
        run_logged(command, path.with_suffix(".log"), env)
    except RuntimeError as err:
        failure = err
    elapsed = time.monotonic() - monotonic_start
    ended = time.time()
    clock_consistent = abs(ended - started - elapsed) <= max(1, elapsed * 0.01)
    if failure is not None and clock_consistent:
        raise failure
    return {
        "output": str(path),
        "concurrency": concurrency,
        "start_utc": datetime.fromtimestamp(started, timezone.utc).isoformat(),
        "finish_utc": datetime.fromtimestamp(ended, timezone.utc).isoformat(),
        "elapsed_seconds": elapsed,
        "wall_seconds": ended - started,
        "clock_consistent": clock_consistent,
        "load_average_before": initial_load,
        "load_average_after": os.getloadavg() if initial_load is not None else None,
    }


def measure_block(args, root, scripts, block, attempt, env, commands, host):
    paths = []
    for position, group in enumerate(arm_order(block, args.previous)):
        sizes = args.sizes if (block + position) % 2 == 0 else reversed(args.sizes)
        for size in sizes:
            path = arm_path(root, size, block, group)
            command = arm_command(args, scripts, group, size, path)
            commands.append(command)
            write_json(root / "commands.json", commands)
            print(f"Block {block + 1}/{args.blocks}, {group}, {size} Properties", flush=True)
            result = run_arm(command, path, env, args.concurrency)
            host.append({**result, "block": block, "attempt": attempt})
            paths.append(path)
            if not result["clock_consistent"]:
                discarded = root / "discarded" / f"block{block}-attempt{attempt}"
                for output in paths:
                    target = discarded / output.parent.name / output.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if output.exists():
                        output.rename(target)
                    output.with_suffix(".log").rename(target.with_suffix(".log"))
                write_json(root / "host.json", host)
                print(f"BENCH-CREATE-CLOCK discarded block {block + 1} attempt {attempt + 1}; see {discarded}", flush=True)
                return False
            write_json(root / "host.json", host)
    return True


def main():
    args = arguments()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    scripts = root / "harness"
    scripts.mkdir()
    for source in Path(__file__).parent.glob("*.py"):
        shutil.copyfile(source, scripts / source.name)
    for size in args.sizes:
        (root / f"size-{size}").mkdir()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    commands, host = [], []
    for block in range(args.blocks):
        for attempt in range(args.clock_retries + 1):
            if measure_block(args, root, scripts, block, attempt, env, commands, host):
                break
        else:
            raise RuntimeError(f"BENCH-CREATE-CLOCK block {block + 1} could not run with a consistent clock")
    write_json(
        root / "comparison.json",
        compare_sizes(args.sizes, [root / f"size-{size}" for size in args.sizes]),
    )


if __name__ == "__main__":
    main()
