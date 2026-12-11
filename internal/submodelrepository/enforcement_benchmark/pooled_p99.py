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

"""Summarize empirical p99 from archived, comparable benchmark blocks."""

import argparse
import itertools
import json
import math
from pathlib import Path

from compare import paired_cases, summary, workloads


ARMS = ("control", "legacy", "candidate")


def nearest_rank_p99(sample_count):
    return math.ceil(99 * sample_count / 100)


def raw_durations(run, path):
    samples = run.get("durations_ms")
    if (
        not isinstance(samples, list)
        or not samples
        or len(samples) != run["samples"]
        or any(
            type(value) not in (int, float)
            or not math.isfinite(value)
            or value <= 0
            for value in samples
        )
    ):
        raise ValueError(f"BENCH-POOLED-SAMPLES invalid or incomplete raw durations in {path}")
    return samples


def result_path(path):
    path = Path(path)
    return (path / "results.json" if path.is_dir() else path).resolve()


def checked_blocks(blocks):
    expected = None
    used = set()
    for block in blocks:
        paths = tuple(result_path(path) for path in block)
        if len(set(paths)) != len(ARMS) or used.intersection(paths):
            raise ValueError("BENCH-POOLED-BLOCK expected three distinct, unused result files per block")
        used.update(paths)
        builds, metadata, ratios, _ = paired_cases(paths)
        if expected is not None and (builds, metadata) != expected:
            raise ValueError("BENCH-POOLED-BLOCK build or workload changed between blocks")
        expected = builds, metadata
        runs = [workloads(path)[2] for path in paths]
        yield paths, builds, ratios, runs


def pooled_case(key, durations, ratios):
    pooled = {arm: sorted(itertools.chain.from_iterable(durations[arm])) for arm in ARMS}
    count = len(pooled["legacy"])
    rank = nearest_rank_p99(count)
    block_count = len(durations["legacy"][0])
    block_rank = nearest_rank_p99(block_count)
    latency = {arm: pooled[arm][rank - 1] for arm in ARMS}
    return {
        "block_p99": {
            "samples_per_engine_per_block": block_count,
            "nearest_rank": block_rank,
            "is_maximum": block_rank == block_count,
            "comparison": summary((*key, "p99_ms"), ratios),
        },
        "pooled_empirical_p99": {
            "samples_per_engine": count,
            "nearest_rank": rank,
            "is_maximum": rank == count,
            "latency_ms": latency,
            "candidate_over_legacy": latency["candidate"] / latency["legacy"],
            "control_over_legacy": latency["control"] / latency["legacy"],
        },
    }


def analyze(blocks):
    durations = {}
    ratios = {}
    inputs = []
    for paths, builds, pairs, runs in checked_blocks(blocks):
        inputs.append([str(path) for path in paths])
        for key in runs[0]:
            groups = durations.setdefault(key, {arm: [] for arm in ARMS})
            ratios.setdefault(key, []).append(pairs[(*key, "p99_ms")])
            for arm, path, report in zip(ARMS, paths, runs):
                groups[arm].append(raw_durations(report[key][1], path))
    if not inputs or not durations:
        raise ValueError("BENCH-POOLED-BLOCK no completed comparable workload blocks")
    return {
        "pooled_qualification": "supplemental only",
        "builds": builds,
        "blocks": inputs,
        "cases": [pooled_case(key, values, ratios[key]) for key, values in sorted(durations.items())],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--block",
        action="append",
        nargs=3,
        type=Path,
        required=True,
        metavar=("CONTROL", "LEGACY", "CANDIDATE"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = analyze(args.block)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
