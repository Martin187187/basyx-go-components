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
import gzip
import json
import math
import statistics
from pathlib import Path


def full_page_profile(row, *, include_limit=True):
    limit = (f"limit{row['limit']}",) if include_limit else ()
    elements = "ranges" if row["layout"] == "range-list" else "properties"
    maximum = row.get("pagination_max_limit", 1000)
    page_configuration = (f"maxlimit{maximum}",) if maximum != 1000 else ()
    replica_samples = row.get("replica_samples")
    activity = (
        (f"active{sum(count > 0 for count in replica_samples)}",)
        if replica_samples is not None
        else ()
    )
    return "/".join(
        (
            row["policy"],
            row["service"],
            row["layout"],
            row["representation"],
            row.get("level", "deep"),
            row["extent"],
            "mixed" if row["mixed_leaves"] else elements,
            f"{row['property_value_bytes']}B",
            *limit,
            *page_configuration,
            f"start{row['start']}",
            f"replicas{row.get('replicas', 1)}",
            *activity,
            f"cores{row.get('service_cores', 0)}",
            f"pool{row.get('connections_per_pool', 0)}",
            "keepalive" if row.get("keepalive", False) else "per-request-connection",
        )
    )


def full_page_workloads(rows):
    for r in rows:
        if r.get("timing_traced", "database_trace" in r):
            raise ValueError(
                "BENCH-COMPARE-TRACE traced HTTP timings cannot qualify a full-page release"
            )
        replica_samples = r.get("replica_samples")
        if replica_samples is not None and (
            not isinstance(replica_samples, list)
            or len(replica_samples) != r.get("replicas", 1)
            or any(type(count) is not int or count < 0 for count in replica_samples)
            or sum(replica_samples) != r.get("samples")
        ):
            raise ValueError(
                "BENCH-COMPARE-REPLICAS timed samples differ from the recorded replica distribution"
            )
        yield {
            "axis": r["axis"],
            "size": r["root_count"]
            if r["axis"] == "roots"
            else r.get("members_in_first_model", r["properties_in_first_model"]),
            "profile": full_page_profile(r),
            "rules": r["rule_count"],
            "operation": "addressed-submodel"
            if r.get("target") == "point"
            else "full-submodel-page",
            "policy_sha256": r["policy_sha256"],
            "request_sha256": r["request_sha256"],
            "fixture_identity": (
                r.get("fixture_value_sha256"),
                r.get("fixture_has_dates"),
                r.get("etag"),
                r.get("cursor"),
                replica_samples,
                r.get("page_window_sha256"),
            ),
            "response_sha256": r["response_sha256"],
            "row_counts": [
                r[k]
                for k in (
                    "root_count",
                    "properties_in_first_model",
                    "stored_properties",
                    "returned_submodels",
                    "returned_elements",
                    "response_bytes",
                )
            ]
            + [r.get("range_list_members", 0)],
            "runs": [r],
        }


def concept_query_workloads(rows):
    for row in rows:
        yield {
            "axis": row["axis"],
            "size": row["roots"] if row["axis"] == "roots" else row["references"],
            "profile": f"{row['service']}/{row['operation']}",
            "rules": row["policy_rules"],
            "operation": "concept-document-query",
            "policy_sha256": row["policy_sha256"],
            "request_sha256": row["request_sha256"],
            "response_sha256": row["response_sha256"],
            "row_counts": [row[key] for key in ("roots", "references", "returned", "wire_bytes")],
            "fixture_identity": (row["dense_references"], row["dense_reference_width"], row["etag"]),
            "runs": [row],
        }


def workloads(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as f:
        report = json.load(f)
    if not report["complete"] or report.get("engine") == "prototype":
        raise ValueError(
            f"BENCH-COMPARE-PROFILE {path} is incomplete or uses the fixed-policy prototype"
        )
    if report.get("qualification") == "responses-and-plans":
        raise ValueError(
            f"BENCH-COMPARE-PROFILE {path} contains functional checks only"
        )
    cases = {}
    full_pages = report.get("fixed_policy") == "full-list"
    concept_queries = report.get("fixed_policy") == "concept-document-query"
    if full_pages:
        records = full_page_workloads(report["rows"])
    elif concept_queries:
        records = concept_query_workloads(report["rows"])
    else:
        records = report["workloads"]
    for case in records:
        if case.get("unrelated_business_scans"):
            raise ValueError(
                f"BENCH-COMPARE-PLAN unrelated business scans on protected targeted read: {path}"
            )
        if case.get("unrelated_policy_scans"):
            raise ValueError(
                f"BENCH-COMPARE-RULES unrelated compiled rules scanned: {path}"
            )
        for run in case["runs"]:
            profile = case.get("profile") or ("masked" if case["masked"] else "visible")
            key = (
                case["axis"],
                case["size"],
                profile,
                case["rules"],
                run["concurrency"],
            )
            fingerprint = (
                case["policy_sha256"],
                case["response_sha256"],
                case["row_counts"],
                run["samples"],
                1 if full_pages or concept_queries else report["warmups"],
                report["postgres"],
                report["platform"],
                case.get("denied_status", 403),
                report.get("value_bytes"),
                report.get("target_value_sha256"),
                report.get("properties_per_root", 1),
                report.get("supplemental_skew", False),
                report.get("extra_target_properties", 0),
                report.get("recording", "off"),
                report.get("representation", "normal"),
                report.get("reference_target"),
                report.get("restart_samples", 0),
                report.get("resource_requests", 0),
                report.get("parallel_warmups", 0),
                report.get("trace_concurrency", 0),
                report.get("collection_children", 0),
                report.get("create_properties", 0),
                report.get("create_shape") or "flat",
                case.get("operation", "property"),
                case.get("request_sha256"),
                case.get("committed", {}).get("snapshot_shape_sha256"),
                case.get("fixture_identity"),
                report.get("postgres_text"),
            )
            if key in cases:
                raise ValueError(f"BENCH-COMPARE-DUPLICATE {path}: {key}")
            cases[key] = (fingerprint, run)
    build = {
        k: report.get(k)
        for k in (
            "engine",
            "revision",
            "binaries",
            "schema_sha256",
            "control_grants",
            "controller_mode",
        )
    }
    harness = report.get("harness", {}).get("inputs_sha256")
    return build, harness, cases


def slowdown(sample, reference, metric):
    return reference / sample if metric == "requests_per_second" else sample / reference


def paired_cases(paths):
    control_build, control_harness, control = workloads(paths[0])
    legacy_build, legacy_harness, legacy = workloads(paths[1])
    candidate_build, candidate_harness, candidate = workloads(paths[2])
    if control_build != legacy_build or legacy_build["engine"] not in (
        "normal",
        "legacy",
        None,
    ):
        raise ValueError(
            "BENCH-COMPARE-BASELINE both controls must use identical legacy service binaries"
        )
    if control_harness != legacy_harness or legacy_harness != candidate_harness:
        raise ValueError(
            "BENCH-COMPARE-HARNESS harness source differs within the block"
        )
    if set(control) != set(legacy) or set(legacy) != set(candidate):
        raise ValueError("BENCH-COMPARE-CASES workload sets differ")
    pairs = {}
    for key, (metadata, reference) in legacy.items():
        if metadata != control[key][0] or metadata != candidate[key][0]:
            raise ValueError(
                f"BENCH-COMPARE-INPUT policy, fixture, result, or environment differs: {key}"
            )
        metrics = ("p50_ms", "p95_ms", "p99_ms", "requests_per_second")
        if "patch_p95_ms" in reference:
            metrics += ("patch_p50_ms", "patch_p95_ms", "get_p50_ms", "get_p95_ms")
        for metric in metrics:
            noise = slowdown(control[key][1][metric], reference[metric], metric)
            observed = slowdown(candidate[key][1][metric], reference[metric], metric)
            pairs[(*key, metric)] = (noise, observed)
    builds = {
        "legacy": legacy_build,
        "candidate": candidate_build,
        "harness_inputs_sha256": legacy_harness,
    }
    metadata = {k: v[0] for k, v in legacy.items()}
    costs = full_page_width_costs(control, legacy, candidate)
    costs.update(full_page_returned_costs(control, legacy, candidate))
    costs.update(named_write_width_costs(control, legacy, candidate))
    return builds, metadata, pairs, costs


def full_page_width_costs(control, legacy, candidate):
    groups = {}
    for key, (_, row) in legacy.items():
        axis, size, profile, rules, concurrency = key
        if axis != "width" or "properties_in_first_model" not in row:
            continue
        member = "Range" if row["layout"] == "range-list" else "Property"
        actual = (
            row["range_list_members"]
            if member == "Range"
            else row["properties_in_first_model"]
        )
        if actual != size:
            raise ValueError(
                f"BENCH-COMPARE-MEMBERS fixture width differs from stored {member} count"
            )
        # A visible page can grow with the fixture. The three arms must still
        # agree on its exact response at each size before comparing the slope.
        identity = (
            row["request_sha256"],
            row["policy_sha256"],
            row["root_count"],
            row["samples"],
            row.get("fixture_value_sha256"),
            row.get("fixture_has_dates"),
            row.get("target", "page"),
            tuple(row.get("replica_samples") or ()),
        )
        groups.setdefault((profile, rules, concurrency, member, identity), []).append(
            (size, key)
        )
    return added_member_costs(groups, control, legacy, candidate)


def full_page_returned_costs(control, legacy, candidate):
    groups = {}
    for key, (_, row) in legacy.items():
        axis, _, _, rules, concurrency = key
        if (
            axis != "roots"
            or row.get("representation") != "full"
            or row.get("target") == "point"
        ):
            continue
        returned = row.get("returned_submodels")
        window = row.get("page_window_sha256")
        if not returned or returned != row["limit"] or not window:
            continue
        identity = (
            row["root_count"],
            row["properties_in_first_model"],
            row["stored_properties"],
            row["samples"],
            row["policy_sha256"],
            row.get("fixture_value_sha256"),
            row.get("fixture_has_dates"),
            window,
            tuple(row.get("replica_samples") or ()),
        )
        profile = full_page_profile(row, include_limit=False)
        profile += f"/stored{row['root_count']}"
        groups.setdefault((profile, rules, concurrency, "Submodel", identity), []).append(
            (returned, key)
        )
    return added_member_costs(groups, control, legacy, candidate)


def named_write_width_costs(control, legacy, candidate):
    groups = {}
    for key, (_, row) in legacy.items():
        axis, size, profile, rules, concurrency = key
        if axis != "width" or "named_write_members" not in row:
            continue
        if row["named_write_members"] != size:
            raise ValueError("BENCH-COMPARE-NAMED-WIDTH stored Property count differs from the measured axis")
        identity = (row["named_write_policy"], row["samples"], row["named_write_warmups"])
        groups.setdefault((profile, rules, concurrency, "Property", identity), []).append((size, key))
    return added_member_costs(groups, control, legacy, candidate)


def added_member_costs(groups, control, legacy, candidate):
    costs = {}
    for (profile, rules, concurrency, member, _), keys in groups.items():
        (low, first), *larger = sorted(keys)
        for high, end in larger:
            for metric in ("p50_ms", "p95_ms", "p99_ms"):
                costs[low, high, profile, rules, concurrency, member, metric] = tuple(
                    (arm[end][1][metric] - arm[first][1][metric]) * 1000 / (high - low)
                    for arm in (control, legacy, candidate)
                )
    return costs


def difference_verdict(interval):
    if interval is None:
        return "inconclusive"
    if interval[1] <= 0:
        return "no greater marginal cost"
    if interval[0] > 0:
        return "greater marginal cost"
    return "inconclusive"


def median_interval(values):
    # Invert the two-sided binomial sign test for the population median.
    ordered = sorted(values)
    sample_count = len(ordered)
    successes = 0
    for rank in range(1, sample_count // 2 + 1):
        successes += math.comb(sample_count, rank - 1)
        if 2 * successes / (2**sample_count) > 0.05:
            break
        lower, upper = ordered[rank - 1], ordered[-rank]
    return [lower, upper] if sample_count >= 6 else None


def summary(key, pairs):
    axis, size, profile, rules, concurrency, metric = key
    noise_limit = max(max(noise, 1 / noise) for noise, _ in pairs)
    observed = [value for _, value in pairs]
    bounds = median_interval(observed)
    verdict = "inconclusive"
    versus_legacy = "inconclusive"
    if bounds is not None:
        if bounds[0] > 1:
            versus_legacy = "slower"
        elif bounds[1] <= 1:
            versus_legacy = "no slower"
        if bounds[0] > noise_limit:
            verdict = "regression"
        elif bounds[1] <= noise_limit:
            verdict = "within measured repeatability"
    return {
        "axis": axis,
        "size": size,
        "profile": profile,
        "rules": rules,
        "concurrency": concurrency,
        "metric": metric,
        "median_slowdown": statistics.median(observed),
        "versus_legacy": versus_legacy,
        "noise_limit": noise_limit,
        "median_slowdown_95_interval": bounds,
        "paired_slowdowns": observed,
        "outcome": verdict,
    }


def read_cost_summary(key, blocks):
    low, high, profile, rules, concurrency, member, metric = key
    controls, references, candidates = zip(*blocks)
    differences = [c - r for c, r in zip(candidates, references)]
    repeat_differences = [c - r for c, r in zip(controls, references)]
    interval = median_interval(differences)
    return {
        "from_members": low,
        "to_members": high,
        "member_type": member,
        "profile": profile,
        "rules": rules,
        "concurrency": concurrency,
        "metric": metric,
        "median_microseconds_per_added_member": {
            "control": statistics.median(controls),
            "reference": statistics.median(references),
            "candidate": statistics.median(candidates),
        },
        "paired_differences_us_per_member": differences,
        "median_difference_us_per_member": statistics.median(differences),
        "median_difference_95_interval": interval,
        "paired_control_differences_us_per_member": repeat_differences,
        "versus_legacy_marginal_cost": difference_verdict(interval),
    }


def scaling_pairs(block, metadata):
    sizes_by_workload = {}
    for axis, size, profile, rules, concurrency in metadata:
        sizes_by_workload.setdefault((axis, profile, rules, concurrency), []).append(
            size
        )
    for (axis, profile, rules, concurrency), sizes in sizes_by_workload.items():
        small, *larger = sorted(sizes)
        base = (axis, small, profile, rules, concurrency)
        for large in larger:
            expanded = (axis, large, profile, rules, concurrency)
            # Ignore row counts only. The request, policy, output and sampling must match.
            initial, final = metadata[base], metadata[expanded]
            if initial[:2] + initial[3:] != final[:2] + final[3:]:
                continue
            for metric in ("p50_ms", "p95_ms", "p99_ms", "requests_per_second"):
                small_control, small_candidate = block[(*base, metric)]
                large_control, large_candidate = block[(*expanded, metric)]
                yield (
                    (small, *expanded, metric),
                    (large_control / small_control, large_candidate / small_candidate),
                )


def scaling_summary(key, pairs):
    small, *case = key
    result = summary(case, pairs)
    return {
        "axis": result["axis"],
        "from_size": small,
        "to_size": result["size"],
        "profile": result["profile"],
        "rules": result["rules"],
        "concurrency": result["concurrency"],
        "metric": result["metric"],
        "median_relative_growth": result["median_slowdown"],
        "median_relative_growth_95_interval": result["median_slowdown_95_interval"],
        "paired_relative_growth": result["paired_slowdowns"],
        "control_growth_noise_limit": result["noise_limit"],
        "versus_legacy_growth": {
            "slower": "greater growth",
            "no slower": "no greater growth",
            "inconclusive": "inconclusive",
        }[result["versus_legacy"]],
    }


def main():
    parser = argparse.ArgumentParser(
        description="Compare independent same-host blocks of legacy A/A and candidate runs."
    )
    parser.add_argument(
        "--block",
        nargs=3,
        type=Path,
        action="append",
        required=True,
        metavar=("LEGACY_CONTROL", "LEGACY_REFERENCE", "CANDIDATE"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    results = {}
    scaling = {}
    marginal_costs = {}
    seen = set()
    identity = None
    for paths in args.block:
        for path in paths:
            resolved = path.resolve()
            if resolved in seen:
                raise ValueError(f"BENCH-COMPARE-BLOCK repeated sample source {path}")
            seen.add(resolved)
        builds, metadata, block, costs = paired_cases(paths)
        if identity is not None and identity != (builds, metadata):
            raise ValueError(
                "BENCH-COMPARE-BLOCKINPUT build, harness or workload changed between blocks"
            )
        identity = (builds, metadata)
        for key, pair in block.items():
            results.setdefault(key, []).append(pair)
        for key, slopes in costs.items():
            marginal_costs.setdefault(key, []).append(slopes)
        for key, pair in scaling_pairs(block, metadata):
            scaling.setdefault(key, []).append(pair)
    output = {
        "blocks": len(args.block),
        "builds": identity[0],
        "cases": [summary(k, v) for k, v in sorted(results.items())],
        "scaling": [scaling_summary(k, v) for k, v in sorted(scaling.items())],
        "marginal_read_cost": [
            read_cost_summary(k, v) for k, v in sorted(marginal_costs.items())
        ],
    }
    with args.output.open("x") as file:
        json.dump(output, file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
