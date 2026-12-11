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

"""Recalculate absolute and per-Property CREATE costs from completed fresh-database arms."""

import argparse
import gzip
import itertools
import json
import re
import statistics
from collections import defaultdict
from pathlib import Path

from compare import difference_verdict, median_interval, paired_cases, slowdown, summary
from run import positive_sizes, write_json

LEGACY_GROUPS = ("control", "reference")
METRICS = ("p50_ms", "p95_ms", "p99_ms", "requests_per_second")


def arm_files(folder):
    found = {}
    for path in folder.iterdir():
        match = re.fullmatch(
            r"block(\d+)-(control|reference|candidate|previous)(\.json\.gz)?", path.name
        )
        if match is None:
            continue
        key = (int(match[1]), match[2])
        source = path if match[3] else path / "results.json"
        if key in found or not source.is_file():
            raise ValueError(
                f"BENCH-CREATE-ARMS missing or duplicated result for {path}"
            )
        found[key] = source
    return found


def study_inputs(sizes, folders):
    if len(sizes) != 2 or sizes[0] >= sizes[1] or len(folders) != 2:
        raise ValueError(
            "BENCH-CREATE-SIZES need two increasing sizes and their result folders"
        )
    small, large = (arm_files(folder) for folder in folders)
    groups = {g for _, g in small}
    blocks = sorted({b for b, _ in small})
    if not {"control", "reference", "candidate"} <= groups or blocks != list(
        range(len(blocks))
    ):
        raise ValueError(
            "BENCH-CREATE-ARMS missing legacy controls, candidate or consecutive blocks"
        )
    if set(small) != set(large) or set(small) != set(itertools.product(blocks, groups)):
        raise ValueError("BENCH-CREATE-ARMS different or incomplete arm sets")
    return dict(zip(sizes, (small, large))), sorted(groups), blocks


def workload_values(path, size):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as stream:
        report = json.load(stream)
    common = {
        k: report[k]
        for k in (
            "engine",
            "revision",
            "binaries",
            "seed_properties",
            "samples",
            "first_post_property_counts",
            "request_timeout_seconds",
            "postgres",
            "platform",
            "warmups",
            "recording",
            "control_grants",
            "controller_mode",
        )
    }
    common["harness"] = report["harness"]["inputs_sha256"]
    fingerprints, values = {}, {}
    if not report["workloads"]:
        raise ValueError(f"BENCH-CREATE-CASES no timed workloads in {path}")
    for case in report["workloads"]:
        (run,) = case["runs"]
        counts = case["row_counts"].copy()
        verified = counts.pop("verified_new_properties")
        if (
            case["size"] != size
            or run["samples"] <= 0
            or verified != size * run["samples"]
        ):
            raise ValueError(
                f"BENCH-CREATE-ROWS incomplete input or durable row verification in {path}"
            )
        key = (case["axis"], case["profile"], case["rules"], run["concurrency"])
        fingerprints[key] = (
            counts,
            case["policy_sha256"],
            case["operation"],
            case["denied_status"],
        )
        values[key] = (run, verified // run["samples"])
    return (common, fingerprints), values


def load_block(files, block, groups, identities):
    values = {}
    for size, paths in files.items():
        for group in groups:
            path = paths[block, group]
            signature, cases = workload_values(path, size)
            if identities.setdefault(group, signature) != signature:
                raise ValueError(
                    f"BENCH-CREATE-SEED build, seed, policy or sampling changed in {path}"
                )
            values[group, size] = cases
    return values


def size_effect(values, sizes, group, key, metric):
    (small, small_count), (large, large_count) = (
        values[group, size][key] for size in sizes
    )
    growth = slowdown(large[metric], small[metric], metric)
    slope = (
        None
        if metric == "requests_per_second"
        else (large[metric] - small[metric]) * 1000 / (large_count - small_count)
    )
    return growth, slope


def slope_report(sizes, key, blocks):
    group, axis, profile, rules, concurrency, metric = key
    controls, references, candidates = zip(*blocks)
    differences = [c - r for c, r in zip(candidates, references)]
    repeat_differences = [c - r for c, r in zip(controls, references)]
    interval = median_interval(differences)
    result = {
        "group": group,
        "axis": axis,
        "profile": profile,
        "rules": rules,
        "concurrency": concurrency,
        "metric": metric,
        "from_verified_properties_per_request": sizes[0],
        "to_verified_properties_per_request": sizes[1],
        "microseconds_per_added_property": {
            "control": statistics.median(controls),
            "reference": statistics.median(references),
            group: statistics.median(candidates),
        },
        "paired_slopes_us_per_property": [
            {"control": c, "reference": r, group: b} for c, r, b in blocks
        ],
        "median_difference_us_per_property": statistics.median(differences),
        "median_difference_95_interval": interval,
        "paired_differences_us_per_property": differences,
        "control_median_difference_us_per_property": statistics.median(
            repeat_differences
        ),
        "control_median_difference_95_interval": median_interval(repeat_differences),
        "paired_control_differences_us_per_property": repeat_differences,
        "control_max_abs_difference_us_per_property": max(map(abs, repeat_differences)),
        "versus_legacy_marginal_cost": difference_verdict(interval),
    }
    if min(references) > 0:
        ratios = [c / r for c, r in zip(candidates, references)]
        result.update(
            median_ratio=statistics.median(ratios),
            median_ratio_95_interval=median_interval(ratios),
        )
    return result


def collect_size_effects(values, sizes, groups, relative, slopes):
    for key in values["reference", sizes[0]]:
        for metric in METRICS:
            outcomes = {
                group: size_effect(values, sizes, group, key, metric)
                for group in groups
            }
            for group in (g for g in groups if g not in LEGACY_GROUPS):
                k = (group, *key, metric)
                relative[k].append(outcomes[group][0] / outcomes["reference"][0])
                if metric != "requests_per_second":
                    slopes[k].append(
                        tuple(outcomes[g][1] for g in (*LEGACY_GROUPS, group))
                    )


def ratio_report(key, ratios):
    axis, size, profile, rules, concurrency, metric = key
    return {
        "axis": axis,
        "size": size,
        "profile": profile,
        "rules": rules,
        "concurrency": concurrency,
        "metric": metric,
        "median_ratio": statistics.median(ratios),
        "median_ratio_95_interval": median_interval(ratios),
        "paired_ratios": ratios,
    }


def compare_candidate_slopes(slopes):
    results = []
    for (group, *case), measurements in sorted(slopes.items()):
        previous = slopes.get(("previous", *case))
        if group != "candidate" or previous is None:
            continue
        axis, profile, rules, concurrency, metric = case
        differences = [
            current[2] - prior[2] for current, prior in zip(measurements, previous)
        ]
        interval = median_interval(differences)
        results.append(
            {
                "axis": axis,
                "profile": profile,
                "rules": rules,
                "concurrency": concurrency,
                "metric": metric,
                "paired_differences_us_per_property": differences,
                "median_difference_us_per_property": statistics.median(differences),
                "median_difference_95_interval": interval,
                "versus_previous_marginal_cost": difference_verdict(interval),
            }
        )
    return results


def collect_absolute(files, block, groups, identities, absolute, direct):
    for size, indexed in files.items():
        candidates = {}
        for group in (g for g in groups if g not in LEGACY_GROUPS):
            paths = [indexed[block, g] for g in (*LEGACY_GROUPS, group)]
            builds, metadata, pairs, _ = paired_cases(paths)
            if identities.setdefault((group, size), (builds, metadata)) != (
                builds,
                metadata,
            ):
                raise ValueError(
                    f"BENCH-CREATE-BLOCKINPUT build or workload changed for {group} at size {size}"
                )
            candidates[group] = pairs
            for key, pair in pairs.items():
                absolute[group, key].append(pair)
        if "previous" in candidates:
            for key, (_, ratio) in candidates["candidate"].items():
                direct[key].append(ratio / candidates["previous"][key][1])


def compare_sizes(sizes, folders):
    files, groups, blocks = study_inputs(sizes, folders)
    absolute, relative, slopes, direct = (defaultdict(list) for _ in range(4))
    identities, paired_identities = {}, {}
    for block in blocks:
        values = load_block(files, block, groups, identities)
        collect_absolute(files, block, groups, paired_identities, absolute, direct)
        collect_size_effects(values, sizes, groups, relative, slopes)
    return {
        "blocks": len(blocks),
        "absolute": [
            {"group": g, **summary(k, v)} for (g, k), v in sorted(absolute.items())
        ],
        "marginal_cost": [slope_report(sizes, k, v) for k, v in sorted(slopes.items())],
        "descriptive_relative_growth": [
            {
                "group": g,
                **ratio_report(
                    (axis, sizes[1], profile, rules, concurrency, metric), v
                ),
                "from_size": sizes[0],
            }
            for (g, axis, profile, rules, concurrency, metric), v in sorted(
                relative.items()
            )
        ],
        "candidate_to_previous": [
            ratio_report(k, v) for k, v in sorted(direct.items())
        ],
        "candidate_to_previous_marginal_cost": compare_candidate_slopes(slopes),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--inputs",
        nargs=2,
        type=Path,
        required=True,
        metavar=("SMALL_RESULTS", "LARGE_RESULTS"),
    )
    parser.add_argument("--sizes", type=positive_sizes, default=[1000, 100001])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    write_json(args.output, compare_sizes(args.sizes, args.inputs))


if __name__ == "__main__":
    main()
