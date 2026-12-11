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


"""Replay one verified full Submodel workload against preprovisioned replicas."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from datetime import datetime
from fractions import Fraction
import hashlib
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import math
from pathlib import Path
from queue import Empty, SimpleQueue
import re
import socket
import time
from urllib.parse import urlsplit

from compare import read_cost_summary, slowdown, summary as paired_summary


SECOND = 1_000_000_000
CLOCK_TOLERANCE_NS = 100_000_000
CHUNK_SIZE = 64 * 1024
PAGE_PATH = re.compile(r"/submodels(?:/[A-Za-z0-9_-]+)?(?:\?[^\s#]*)?")
IDENTITY_FIELDS = (
    "axis", "policy", "policy_sha256", "request_sha256", "page_window_sha256",
    "root_count", "members_in_first_model", "stored_properties", "returned_submodels", "returned_elements",
    "response_sha256", "response_bytes", "etag", "cursor", "rule_count", "limit",
    "fixture_value_sha256", "layout", "representation", "target",
)
ARMS = ("legacy-control", "legacy-reference", "protected")
DEPLOYMENT_FIELDS = ("topology_sha256", "replayer_sha256", "window_seconds", "replicas", "generator_hosts")
RESPONSE_FIELDS = {"response_sha256", "response_bytes", "etag", "cursor", "returned_elements"}
SCALE_AXES = {
    "stored": ("root_count", "Stored Submodel", "roots", {"root_count", "stored_properties"}),
    "width": ("members_in_first_model", "Property", "width",
              {"members_in_first_model", "stored_properties"} | RESPONSE_FIELDS),
    "returned": ("returned_submodels", "Returned Submodel", "roots",
                 {"returned_submodels", "limit", "request_sha256"} | RESPONSE_FIELDS),
}


def fixture(report, index, path):
    archive = json.loads(report.read_bytes())
    if not archive["complete"] or not PAGE_PATH.fullmatch(path):
        raise ValueError("BENCH-DISTRIBUTED-FIXTURE a completed full Submodel replay is required")
    identity = {field: archive["rows"][index][field] for field in IDENTITY_FIELDS}
    if hashlib.sha256(path.encode()).hexdigest() != identity["request_sha256"]:
        raise ValueError("BENCH-DISTRIBUTED-PATH request differs from the verified replay")
    return identity


def endpoint(value):
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ("http", "https") or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.query or parsed.fragment or any(char.isspace() for char in value)
    ):
        raise ValueError("BENCH-DISTRIBUTED-ENDPOINT expected an HTTP or HTTPS replica base URL")
    return parsed


def token(path):
    value = path.read_text().strip()
    if not value or any(char.isspace() for char in value):
        raise ValueError("BENCH-DISTRIBUTED-TOKEN expected one bearer token in the supplied file")
    return value


def request(connection, path, credential, expected):
    connection.request("GET", path, headers={"Authorization": "Bearer " + credential})
    with connection.getresponse() as response:
        if expected is None or response.status != 200:
            connection.close()
            return response.status, False
        digest = hashlib.sha256()
        total = 0
        while chunk := response.read(CHUNK_SIZE):
            total += len(chunk)
            if total > expected["response_bytes"]:
                connection.close()
                return response.status, False
            digest.update(chunk)
        matches = (
            total == expected["response_bytes"]
            and digest.hexdigest() == expected["response_sha256"]
            and response.getheader("ETag") == expected["etag"]
        )
        return response.status, matches


def preflight(connection, path, allow, deny, denied_status, identity):
    status, matched = request(connection, path, allow, identity)
    if not matched:
        raise ValueError(f"BENCH-DISTRIBUTED-PARITY authorized response differs (HTTP {status})")
    status, _ = request(connection, path, deny, None)
    if status != denied_status:
        raise ValueError(f"BENCH-DISTRIBUTED-DENIAL expected HTTP {denied_status}, got {status}")


def measure(connection, path, credential, expected, available, slot, planned):
    started = time.monotonic_ns()
    status = None
    outcome = "request_error"
    try:
        status, matched = request(connection, path, credential, expected)
        outcome = "matched" if matched else "unexpected_response"
    except (OSError, HTTPException) as error:
        if isinstance(error, TimeoutError):
            outcome = "timeout"
        connection.close()
    finally:
        ended = time.monotonic_ns()
        available.put(slot)
    return {
        "outcome": outcome, "status": status, "dispatch_delay_ns": started - planned,
        "duration_ns": ended - started, "completion_ns": ended - planned,
    }


def sleep_until(deadline):
    remaining = deadline - time.monotonic_ns()
    while remaining > 0:
        time.sleep(remaining / SECOND)
        remaining = deadline - time.monotonic_ns()


def clock_offset():
    return time.time_ns() - time.monotonic_ns()


def dispatch(workers, pools, allow, identity, start, clock, rate, count):
    offered = []
    drift = 0
    for offer in range(count):
        planned = start + offer * SECOND // rate
        next_planned = start + (offer + 1) * SECOND // rate
        sleep_until(planned)
        drift = max(drift, abs(clock_offset() - clock))
        replica = offer % len(pools)
        path, connections, available = pools[replica]
        row = {"replica": replica, "offset_ns": planned - start}
        if time.monotonic_ns() >= next_planned:
            row["outcome"] = "generator_late"
        else:
            try:
                slot = available.get_nowait()
            except Empty:
                row["outcome"] = "client_saturated"
            else:
                row["future"] = workers.submit(
                    measure, connections[slot], path, allow, identity, available, slot, planned,
                )
        offered.append(row)
    for row in offered:
        if future := row.pop("future", None):
            row.update(future.result())
    return offered, max(drift, abs(clock_offset() - clock))


def connected_pool(stack, base, path, slots, timeout):
    factory = HTTPSConnection if base.scheme == "https" else HTTPConnection
    connections = [stack.enter_context(closing(factory(base.hostname, base.port, timeout)))
                   for _ in range(slots)]
    available = SimpleQueue()
    for slot in range(slots):
        available.put(slot)
    return base.path.rstrip("/") + path, connections, available


def run(settings, identity):
    allow, deny = token(settings.token_file), token(settings.denied_token_file)
    replicas = [endpoint(value) for value in settings.replica]
    with ExitStack() as stack:
        pools = []
        for replica, base in enumerate(replicas):
            slots = len(range(replica, settings.in_flight, len(replicas)))
            path, connections, available = connected_pool(
                stack, base, settings.path, slots, settings.timeout,
            )
            preflight(connections[0], path, allow, deny, settings.denied_status, identity)
            pools.append((path, connections, available))
        workers = stack.enter_context(ThreadPoolExecutor(max_workers=settings.in_flight))
        warmups = [
            workers.submit(request, connection, path, allow, identity)
            for path, connections, _ in pools for connection in connections
        ]
        if not all(future.result()[1] for future in warmups):
            raise ValueError("BENCH-DISTRIBUTED-WARMUP a replica returned different data")
        clock = clock_offset()
        start = settings.start_ns - clock
        if start <= time.monotonic_ns():
            raise ValueError("BENCH-DISTRIBUTED-START shared start time passed during preflight")
        return dispatch(
            workers, pools, allow, identity, start, clock, settings.rate,
            settings.rate * settings.seconds,
        )


def summary(samples, window_ns):
    counts = dict(Counter(row["outcome"] for row in samples))
    matched = [row for row in samples if row["outcome"] == "matched"]
    delays = sorted(row["completion_ns"] / 1e6 for row in matched)
    offered_by_replica = dict(Counter(row["replica"] for row in samples))
    matched_by_replica = dict(Counter(row["replica"] for row in matched))
    return {
        "offered": len(samples),
        "outcomes": counts,
        "offered_by_replica": offered_by_replica,
        "matched_by_replica": matched_by_replica,
        "verified_throughput": sum(
            row["offset_ns"] + row["completion_ns"] < window_ns for row in matched
        ) / (window_ns / SECOND),
        **{f"successful_p{p}_ms": delays[math.ceil(p * len(delays) / 100) - 1] if delays else None
           for p in (50, 95, 99)},
    }


def common_workload(report):
    return (
        report["arm"], report["deployment"], report["window_seconds"],
        report["start_epoch_ns"], report["replicas"], report["fixture"],
        report["topology_sha256"], report["build_id"], report["replayer_sha256"],
    )


def combine(reports):
    common = common_workload(reports[0])
    generators = {report["generator"] for report in reports}
    if len(generators) != len(reports) or any(
        report["max_clock_drift_ns"] > CLOCK_TOLERANCE_NS or common_workload(report) != common
        for report in reports
    ):
        raise ValueError("BENCH-DISTRIBUTED-MERGE reports must match one arm and measurement window")
    samples = []
    for report in reports:
        if len(report["samples"]) != report["offered_per_second"] * report["window_seconds"]:
            raise ValueError("BENCH-DISTRIBUTED-MERGE incomplete generator report")
        samples.extend(report["samples"])
    arm, deployment, seconds, start, replicas, identity, topology, build, replayer = common
    window_ns = seconds * SECOND
    last_completion = max(row["offset_ns"] + row.get("completion_ns", 0) for row in samples)
    return {
        "arm": arm, "deployment": deployment, "start_epoch_ns": start, "fixture": identity,
        "build_id": build, "topology_sha256": topology, "replayer_sha256": replayer,
        "end_epoch_ns": start + max(window_ns, last_completion),
        "generator_count": len(generators), "window_seconds": seconds, "replicas": replicas,
        "generator_hosts": sorted({report["host"] for report in reports}),
        "generator_load": {
            report["generator"]: {
                "offered_per_second": report["offered_per_second"],
                "in_flight": report["in_flight"],
                "timeout": report["timeout"],
            }
            for report in reports
        },
        "offered_per_second": sum(report["offered_per_second"] for report in reports),
        "measurement": summary(samples, window_ns),
    }


def comparison_settings(report):
    settings = tuple(report[key] for key in DEPLOYMENT_FIELDS)
    return settings + (report["generator_load"], report["measurement"]["offered_by_replica"])


def paired_workload(report):
    return report["fixture"], comparison_settings(report)


def verify_disjoint_windows(arms):
    windows = sorted((arm["start_epoch_ns"], arm["end_epoch_ns"]) for arm in arms)
    if any(left[1] > right[0] for left, right in zip(windows, windows[1:])):
        raise ValueError("BENCH-DISTRIBUTED-COMPARE overlapping or reused measurement windows")


def verify_blocks(blocks):
    if not blocks:
        raise ValueError("BENCH-DISTRIBUTED-COMPARE at least one complete block is required")
    control, reference, candidate = blocks[0]
    build_order = (control["build_id"], reference["build_id"], candidate["build_id"])
    if build_order[0] != build_order[1] or build_order[0] == build_order[2]:
        raise ValueError("BENCH-DISTRIBUTED-COMPARE compare two legacy controls and one candidate build")
    workload = paired_workload(reference)
    for block in blocks:
        if tuple(arm["arm"] for arm in block) != ARMS:
            raise ValueError("BENCH-DISTRIBUTED-COMPARE expected CONTROL REFERENCE PROTECTED")
        for arm, build in zip(block, build_order):
            if arm["build_id"] != build or paired_workload(arm) != workload:
                raise ValueError("BENCH-DISTRIBUTED-COMPARE fixture, build or topology differs")
            if arm["end_epoch_ns"] <= arm["start_epoch_ns"]:
                raise ValueError("BENCH-DISTRIBUTED-COMPARE invalid measurement window")
    verify_disjoint_windows(arm for block in blocks for arm in block)


def full_response_sample(measurement):
    return measurement["outcomes"] == {"matched": measurement["offered"]}


def measure_parity(blocks, metric, field, needs_complete_responses):
    cases = []
    excluded = Counter()
    for block in blocks:
        control, reference, candidate = (arm["measurement"] for arm in block)
        measurements = (control, reference, candidate)
        if any(value["outcomes"].get("generator_late", 0) for value in measurements):
            excluded["generator_late"] += 1
            continue
        if needs_complete_responses and not all(full_response_sample(value) for value in measurements):
            excluded["incomplete_responses"] += 1
            continue
        if any(not value[field] or value[field] < 0 for value in measurements):
            excluded["zero_or_missing_metric"] += 1
            continue
        cases.append((
            slowdown(control[field], reference[field], metric),
            slowdown(candidate[field], reference[field], metric),
        ))
    if not cases:
        return {"metric": metric, "outcome": "inconclusive", "excluded_blocks": dict(excluded)}
    example = blocks[0][1]
    fixture = example["fixture"]
    slots = sum(load["in_flight"] for load in example["generator_load"].values())
    size = fixture["members_in_first_model"] if fixture["axis"] == "width" else fixture["root_count"]
    key = (fixture["axis"], size, fixture["policy"], fixture["rule_count"], slots, metric)
    return paired_summary(key, cases) | {"compared_blocks": len(cases), "excluded_blocks": dict(excluded)}


def compare_blocks(blocks):
    verify_blocks(blocks)
    measurements = [arm["measurement"] for block in blocks for arm in block]
    return {
        "fixture": blocks[0][1]["fixture"],
        "topology_sha256": blocks[0][1]["topology_sha256"],
        "paired_blocks": len(blocks),
        "all_responses_verified": all(full_response_sample(value) for value in measurements),
        "outcomes": [{arm["arm"]: arm["measurement"]["outcomes"] for arm in block} for block in blocks],
        "metrics": [
            measure_parity(blocks, f"p{p}_ms", f"successful_p{p}_ms", True) for p in (50, 95, 99)
        ] + [measure_parity(blocks, "requests_per_second", "verified_throughput", False)],
    }


def scaling_fixtures(axis, lower, upper):
    size, unit, expected_axis, varying = SCALE_AXES[axis]
    for row in (lower, upper):
        if row["axis"] != expected_axis:
            raise ValueError("BENCH-DISTRIBUTED-SCALING the archived axis does not match the requested axis")
    for name in lower.keys() | upper.keys():
        if name not in varying and lower.get(name) != upper.get(name):
            raise ValueError(f"BENCH-DISTRIBUTED-SCALING fixed fixture field differs: {name}")
    low, high = lower[size], upper[size]
    if high <= low:
        raise ValueError("BENCH-DISTRIBUTED-SCALING the upper fixture must grow the selected axis")
    if axis == "returned" and not all(row["limit"] == row["returned_submodels"] for row in (lower, upper)):
        raise ValueError("BENCH-DISTRIBUTED-SCALING every requested Submodel must be returned")
    if axis == "width" and upper["stored_properties"] - lower["stored_properties"] != high - low:
        raise ValueError("BENCH-DISTRIBUTED-SCALING stored Properties must grow only in the selected model")
    if axis == "stored" and upper["stored_properties"] - lower["stored_properties"] != high - low:
        raise ValueError("BENCH-DISTRIBUTED-SCALING the stored-root fixture needs one Property per added Submodel")
    return low, high, unit


def marginal_cost(pairs, field, key):
    delta = key[1] - key[0]
    results = []
    for low, high in pairs:
        smaller = [arm["measurement"] for arm in low]
        larger = [arm["measurement"] for arm in high]
        if not all(full_response_sample(m) and m[field] and m[field] > 0 for m in smaller + larger):
            continue
        if field == "verified_throughput":
            results.append(tuple(1e6 * (1 / large[field] - 1 / small[field]) / delta
                                 for small, large in zip(smaller, larger)))
        else:
            results.append(tuple(1e3 * (large[field] - small[field]) / delta
                                 for small, large in zip(smaller, larger)))
    if not results:
        return {"metric": key[-1], "versus_legacy_marginal_cost": "inconclusive",
                "compared_blocks": 0, "excluded_blocks": len(pairs)}
    return read_cost_summary(key, results) | {
        "compared_blocks": len(results), "excluded_blocks": len(pairs) - len(results),
    }


def compare_scaling(axis, lower, upper):
    small, large = compare_blocks(lower), compare_blocks(upper)
    if len(lower) != len(upper):
        raise ValueError("BENCH-DISTRIBUTED-SCALING each lower block needs a paired upper block")
    verify_disjoint_windows(arm for block in lower + upper for arm in block)
    for left, right in zip(lower[0], upper[0]):
        if left["build_id"] != right["build_id"] or comparison_settings(left) != comparison_settings(right):
            raise ValueError("BENCH-DISTRIBUTED-SCALING both sizes need the same builds, load and capacity")
    first, last = small["fixture"], large["fixture"]
    low, high, unit = scaling_fixtures(axis, first, last)
    slots = sum(load["in_flight"] for load in lower[0][1]["generator_load"].values())
    prefix = (low, high, first["policy"], first["rule_count"], slots, unit)
    paired = list(zip(lower, upper))
    return {
        "axis": axis, "lower": small, "upper": large,
        "marginal_cost": [
            marginal_cost(paired, f"successful_p{p}_ms", (*prefix, f"p{p}_ms")) for p in (50, 95, 99)
        ] + [marginal_cost(paired, "verified_throughput", (*prefix, "reciprocal_verified_throughput"))],
    }


def load_step_identity(arm):
    loads = arm["generator_load"]
    rate = arm["offered_per_second"]
    if (rate <= 0 or rate != sum(load["offered_per_second"] for load in loads.values())
            or arm["measurement"]["offered"] != rate * arm["window_seconds"]):
        raise ValueError("BENCH-DISTRIBUTED-LOADRATE the offered rate must match the generators and samples")
    mix = {
        name: (load["in_flight"], load["timeout"], Fraction(load["offered_per_second"], rate))
        for name, load in loads.items()
    }
    return (arm["fixture"], arm["build_id"], mix, *(arm[key] for key in DEPLOYMENT_FIELDS))


def compare_load_step(rate, blocks):
    result = compare_blocks(blocks)
    measurements = {name: [block[i]["measurement"] for block in blocks] for i, name in enumerate(ARMS)}
    return result | {
        "offered_per_second": rate,
        "fully_served_blocks": {
            name: sum(full_response_sample(value) for value in values)
            for name, values in measurements.items()
        },
        "verified_throughput_per_block": {
            name: [value["verified_throughput"] for value in values]
            for name, values in measurements.items()
        },
    }


def compare_load_sweep(blocks):
    by_rate = {}
    expected = None
    for block in blocks:
        identities = tuple(load_step_identity(arm) for arm in block)
        if expected is None:
            expected = identities
        if identities != expected:
            raise ValueError("BENCH-DISTRIBUTED-LOADSETTINGS keep fixture, builds, topology and generator mix fixed")
        rates = {arm["offered_per_second"] for arm in block}
        if len(rates) != 1:
            raise ValueError("BENCH-DISTRIBUTED-LOADRATE each block must use the same offered rate")
        by_rate.setdefault(rates.pop(), []).append(block)
    if len(by_rate) < 2 or len({len(arms) for arms in by_rate.values()}) != 1:
        raise ValueError("BENCH-DISTRIBUTED-LOADBLOCKS use at least two rates with equal repeated blocks")
    verify_disjoint_windows(arm for block in blocks for arm in block)
    steps = [compare_load_step(rate, group) for rate, group in sorted(by_rate.items())]
    return {
        "fixture": steps[0]["fixture"],
        "topology_sha256": steps[0]["topology_sha256"],
        "highest_fully_served_offered_rate": {
            name: max((step["offered_per_second"] for step in steps
                       if step["fully_served_blocks"][name] == step["paired_blocks"]), default=None)
            for name in ARMS
        },
        "steps": steps,
    }


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return result


def start_epoch(value):
    instant = datetime.fromisoformat(value)
    if instant.utcoffset() is None:
        raise argparse.ArgumentTypeError("expected an ISO 8601 timestamp with a time zone")
    return round(instant.timestamp() * SECOND)


def parser():
    top = argparse.ArgumentParser(description=__doc__)
    modes = top.add_subparsers(dest="mode", required=True)
    replay = modes.add_parser("replay", help="send a verified GET workload at a fixed offered rate")
    replay.add_argument("--archive", required=True, type=Path)
    replay.add_argument("--row", default=0, type=int)
    replay.add_argument("--path", required=True)
    replay.add_argument("--replica", action="append", required=True)
    replay.add_argument("--token-file", required=True, type=Path)
    replay.add_argument("--denied-token-file", required=True, type=Path)
    replay.add_argument("--denied-status", choices=(403, 404), type=int, default=403)
    replay.add_argument("--rate", type=positive, required=True)
    replay.add_argument("--seconds", type=positive, required=True)
    replay.add_argument("--in-flight", type=positive, required=True)
    replay.add_argument("--timeout", type=positive, default=120)
    replay.add_argument("--start", dest="start_ns", type=start_epoch, required=True)
    replay.add_argument("--arm", choices=ARMS, required=True)
    replay.add_argument("--generator", required=True)
    replay.add_argument("--deployment", required=True, help="identifier of the recorded topology and build")
    replay.add_argument("--topology", type=Path, required=True, help="shared capacity specification")
    replay.add_argument("--build-id", required=True, help="commit or image digest run on every replica")
    replay.add_argument("--output", type=Path, required=True)
    merge = modes.add_parser("merge", help="pool generator samples for one arm")
    merge.add_argument("reports", type=Path, nargs="+")
    merge.add_argument("--output", type=Path, required=True)
    compare = modes.add_parser("compare", help="compare equivalent three-arm blocks")
    compare.add_argument("--block", action="append", type=Path, nargs=3, required=True,
                         metavar=("CONTROL", "REFERENCE", "PROTECTED"))
    compare.add_argument("--output", type=Path, required=True)
    load = modes.add_parser("load-sweep", help="compare stepped offered load at a fixed fixture and capacity")
    load.add_argument("--block", action="append", type=Path, nargs=3, required=True,
                      metavar=("CONTROL", "REFERENCE", "PROTECTED"))
    load.add_argument("--output", type=Path, required=True)
    scaling = modes.add_parser("scaling", help="compare added latency and service time per data unit")
    scaling.add_argument("--axis", required=True, choices=SCALE_AXES)
    for size in ("lower", "upper"):
        scaling.add_argument(f"--{size}-block", action="append", type=Path, nargs=3, required=True,
                             metavar=("CONTROL", "REFERENCE", "PROTECTED"))
    scaling.add_argument("--output", type=Path, required=True)
    return top


def replay(settings):
    if settings.in_flight < len(settings.replica) or len(set(settings.replica)) != len(settings.replica):
        raise ValueError("BENCH-DISTRIBUTED-REPLICA provide distinct replicas and one connection per replica")
    if settings.row < 0:
        raise ValueError("BENCH-DISTRIBUTED-ROW archive row must be nonnegative")
    identity = fixture(settings.archive, settings.row, settings.path)
    topology = hashlib.sha256(settings.topology.read_bytes()).hexdigest()
    samples, drift = run(settings, identity)
    return {
        "arm": settings.arm, "generator": settings.generator, "deployment": settings.deployment,
        "build_id": settings.build_id, "topology_sha256": topology,
        "replayer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "host": socket.gethostname(), "fixture": identity, "start_epoch_ns": settings.start_ns,
        "replicas": len(settings.replica), "in_flight": settings.in_flight, "timeout": settings.timeout,
        "offered_per_second": settings.rate, "window_seconds": settings.seconds,
        "max_clock_drift_ns": drift,
        "measurement": summary(samples, settings.seconds * SECOND), "samples": samples,
    }


def main():
    options = parser()
    args = options.parse_args()
    if args.output.exists():
        options.error("output already exists")
    if args.mode == "replay":
        report = replay(args)
    elif args.mode == "merge":
        report = combine([json.loads(path.read_bytes()) for path in args.reports])
    elif args.mode == "compare":
        report = compare_blocks(read_blocks(args.block))
    elif args.mode == "load-sweep":
        report = compare_load_sweep(read_blocks(args.block))
    else:
        report = compare_scaling(args.axis, read_blocks(args.lower_block), read_blocks(args.upper_block))
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")


def read_blocks(paths):
    return [[json.loads(path.read_bytes()) for path in block] for block in paths]


if __name__ == "__main__":
    main()
