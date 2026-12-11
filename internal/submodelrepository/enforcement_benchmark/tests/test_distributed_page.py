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


from concurrent.futures import Future
import hashlib
from http.client import HTTPException
import io
import json
from pathlib import Path
from queue import SimpleQueue
import tempfile
import unittest
from unittest.mock import Mock, patch

import distributed_page as benchmark


class DistributedPageTest(unittest.TestCase):
    def test_request_must_match_archive(self):
        path = "/submodels?limit=256"
        expected = dict.fromkeys(benchmark.IDENTITY_FIELDS)
        expected["request_sha256"] = hashlib.sha256(path.encode()).hexdigest()
        with tempfile.TemporaryDirectory() as working:
            report = Path(working) / "results.json"
            report.write_text(json.dumps({"complete": True, "rows": [expected]}))
            self.assertEqual(benchmark.fixture(report, 0, path), expected)
            with self.assertRaisesRegex(ValueError, "request differs"):
                benchmark.fixture(report, 0, "/submodels?limit=32")

    def test_response_requires_all_bytes_and_validator(self):
        body = b'{"a":1}'
        expected = {
            "response_bytes": len(body), "response_sha256": hashlib.sha256(body).hexdigest(),
            "etag": '"known"',
        }
        for content, tag, matches in ((body, '"known"', True), (body, '"wrong"', False),
                                      (body + b' ', '"known"', False)):
            with self.subTest(content=content, tag=tag):
                response = io.BytesIO(content)
                response.status = 200
                response.getheader = Mock(return_value=tag)
                connection = Mock()
                connection.getresponse.return_value = response
                self.assertEqual(benchmark.request(connection, "/submodels", "actor", expected),
                                 (200, matches))

    def test_failed_connection_releases_client_slot(self):
        for error, outcome in ((HTTPException, "request_error"), (TimeoutError, "timeout")):
            with self.subTest(error=error):
                connection = Mock()
                connection.getresponse.side_effect = error
                available = SimpleQueue()
                measured = benchmark.measure(connection, "/submodels", "actor", {}, available, 17, 0)
                self.assertEqual(measured["outcome"], outcome)
                self.assertIsNone(measured["status"])
                self.assertEqual(available.get_nowait(), 17)
                connection.close.assert_called_once()

    def test_scheduler_counts_late_and_busy_slots_without_sending_them(self):
        available = SimpleQueue()
        available.put(0)
        workers = Mock()
        complete = Future()
        complete.set_result({"outcome": "matched", "completion_ns": 10})
        workers.submit.return_value = complete
        pools = [("/submodels", [Mock()], available)]
        with (
            patch.object(benchmark, "sleep_until"),
            patch.object(benchmark, "clock_offset", return_value=0),
            patch.object(benchmark.time, "monotonic_ns", side_effect=[0, 100000000, 500000000]),
        ):
            samples, drift = benchmark.dispatch(workers, pools, "actor", {}, 0, 0, 10, 3)
        self.assertEqual([sample["outcome"] for sample in samples],
                         ["matched", "client_saturated", "generator_late"])
        workers.submit.assert_called_once()
        self.assertEqual(drift, 0)

    def test_merge_uses_raw_successes_and_keeps_failures_in_offered_load(self):
        common = {
            "arm": "protected", "deployment": "test", "window_seconds": 1, "start_epoch_ns": 100,
            "replicas": 1, "fixture": {"policy": "masked"}, "max_clock_drift_ns": 0,
            "offered_per_second": 2, "in_flight": 1, "timeout": 1, "topology_sha256": "topology",
            "build_id": "candidate", "replayer_sha256": "tool",
        }
        recorded = [
            common | {"generator": "left", "host": "lab1", "samples": [
                {"replica": 0, "offset_ns": 0, "outcome": "matched", "completion_ns": 2_000_000},
                {"replica": 0, "offset_ns": 500_000_000, "outcome": "client_saturated"},
            ]},
            common | {"generator": "right", "host": "lab2", "samples": [
                {"replica": 0, "offset_ns": 0, "outcome": "matched", "completion_ns": 3_000_000},
                {"replica": 0, "offset_ns": 500_000_000, "outcome": "matched", "completion_ns": 600_000_000},
            ]},
        ]
        merged = benchmark.combine(recorded)
        self.assertEqual(merged["generator_hosts"], ["lab1", "lab2"])
        self.assertEqual(merged["offered_per_second"], 4)
        self.assertEqual(merged["end_epoch_ns"], 1_100_000_100)
        self.assertEqual(merged["measurement"]["verified_throughput"], 2)
        self.assertEqual(merged["measurement"]["successful_p50_ms"], 3)
        self.assertEqual(merged["measurement"]["successful_p99_ms"], 600)
        self.assertEqual(merged["measurement"]["outcomes"], {"matched": 3, "client_saturated": 1})
        with self.assertRaisesRegex(ValueError, "match one arm"):
            benchmark.combine([recorded[0], recorded[1] | {"start_epoch_ns": 101}])
        with self.assertRaisesRegex(ValueError, "match one arm"):
            benchmark.combine([recorded[0], recorded[1] | {"max_clock_drift_ns": 300_000_000}])

    def test_paired_arms_use_legacy_noise_and_keep_reduced_output_out_of_latency(self):
        examples = [paired_arm(arm, slot * 1_000_000_000) for slot, arm in enumerate(benchmark.ARMS)]
        blocks = [
            [
                arm | {
                    "start_epoch_ns": arm["start_epoch_ns"] + rotation * 4_000_000_000,
                    "end_epoch_ns": arm["end_epoch_ns"] + rotation * 4_000_000_000,
                }
                for arm in examples
            ]
            for rotation in range(6)
        ]
        result = benchmark.compare_blocks(blocks)
        self.assertEqual(result["paired_blocks"], 6)
        self.assertTrue(result["all_responses_verified"])
        self.assertEqual([metric["outcome"] for metric in result["metrics"]],
                         ["regression", "regression", "regression", "within measured repeatability"])
        last = blocks[-1][-1]["measurement"].copy()
        last["outcomes"] = {"matched": 1, "unexpected_response": 1}
        last["verified_throughput"] = 1
        blocks[-1][-1]["measurement"] = last
        result = benchmark.compare_blocks(blocks)
        self.assertFalse(result["all_responses_verified"])
        metrics = result["metrics"]
        self.assertEqual(metrics[2]["excluded_blocks"], {"incomplete_responses": 1})
        self.assertEqual(metrics[2]["outcome"], "inconclusive")
        self.assertEqual(metrics[3]["compared_blocks"], 6)
        with self.assertRaisesRegex(ValueError, "overlapping or reused"):
            benchmark.compare_blocks([blocks[0], blocks[0]])
        blocks[0][-1]["topology_sha256"] = "different resources"
        with self.assertRaisesRegex(ValueError, "fixture, build or topology"):
            benchmark.compare_blocks(blocks)

    def test_scaling_pairs_incremental_cost_with_each_size(self):
        fixed = {"axis": "width", "root_count": 4, "policy": "masked", "rule_count": 1}
        smaller = fixed | {"stored_properties": 1003, "members_in_first_model": 1000}
        larger = fixed | {"stored_properties": 1203, "members_in_first_model": 1200}
        lower = scaling_series(smaller, 0)
        upper = scaling_series(larger, 20_000_000_000)
        for block in upper:
            for arm in block:
                metrics = arm["measurement"]
                for p in (50, 95, 99):
                    metrics[f"successful_p{p}_ms"] += 3 if arm["arm"] == "protected" else 2
        comparison = benchmark.compare_scaling("width", lower, upper)
        p95 = comparison["marginal_cost"][1]
        self.assertEqual(p95["median_microseconds_per_added_member"],
                         {"control": 10, "reference": 10, "candidate": 15})
        self.assertEqual(p95["versus_legacy_marginal_cost"], "greater marginal cost")
        self.assertEqual(comparison["upper"]["paired_blocks"], 6)
        overlap = scaling_series(larger, 16_000_000_000)
        with self.assertRaisesRegex(ValueError, "overlapping or reused"):
            benchmark.compare_scaling("width", lower, overlap)

    def test_scaling_keeps_other_dimensions_fixed(self):
        fixed = {"axis": "roots", "root_count": 120001, "policy": "visible", "rule_count": 1,
                 "members_in_first_model": 1, "stored_properties": 120001, "page_window_sha256": "fixed"}
        small_page = fixed | {"limit": 1, "returned_submodels": 1, "response_sha256": "small"}
        large_page = fixed | {"limit": 32, "returned_submodels": 32, "response_sha256": "large"}
        self.assertEqual(benchmark.scaling_fixtures("returned", small_page, large_page),
                         (1, 32, "Returned Submodel"))
        with self.assertRaisesRegex(ValueError, "must be returned"):
            benchmark.scaling_fixtures("returned", small_page, large_page | {"returned_submodels": 31})
        with self.assertRaisesRegex(ValueError, "fixed fixture field"):
            benchmark.scaling_fixtures("returned", small_page, large_page | {"page_window_sha256": "new cursor"})
        smaller_db = small_page | {"root_count": 100001, "stored_properties": 100001}
        self.assertEqual(benchmark.scaling_fixtures("stored", smaller_db, small_page),
                         (100001, 120001, "Stored Submodel"))
        with self.assertRaisesRegex(ValueError, "one Property per added Submodel"):
            benchmark.scaling_fixtures("stored", smaller_db, small_page | {"stored_properties": 240002})
        with self.assertRaisesRegex(ValueError, "fixed fixture field"):
            benchmark.scaling_fixtures("stored", smaller_db, large_page)

    def test_load_sweep_reports_fully_served_rates_and_keeps_saturation(self):
        lower = load_series(100, 0)
        upper = load_series(200, 20_000_000_000)
        for block in upper:
            block[2]["measurement"].update(
                outcomes={"matched": 160, "client_saturated": 40}, verified_throughput=159,
            )
        result = benchmark.compare_load_sweep(upper + lower)
        self.assertEqual(result["highest_fully_served_offered_rate"], {
            "legacy-control": 200, "legacy-reference": 200, "protected": 100,
        })
        small, large = result["steps"]
        self.assertTrue(small["all_responses_verified"])
        self.assertEqual(large["verified_throughput_per_block"]["protected"], [159] * 6)
        self.assertEqual(large["fully_served_blocks"]["protected"], 0)
        self.assertEqual(large["metrics"][1]["excluded_blocks"], {"incomplete_responses": 6})
        self.assertEqual(large["metrics"][-1]["compared_blocks"], 6)

    def test_load_sweep_requires_equal_blocks_and_fixed_generator_mix(self):
        lower = load_series(100, 0)
        upper = load_series(200, 20_000_000_000)
        with self.assertRaisesRegex(ValueError, "equal repeated blocks"):
            benchmark.compare_load_sweep(lower + upper[:-1])
        with self.assertRaisesRegex(ValueError, "overlapping or reused"):
            benchmark.compare_load_sweep(lower + load_series(200, 0))
        invalid = load_series(200, 20_000_000_000)
        invalid[-1][-1]["measurement"]["offered"] = 199
        with self.assertRaisesRegex(ValueError, "rate must match the generators and samples"):
            benchmark.compare_load_sweep(lower + invalid)
        for block in upper:
            for arm in block:
                arm["generator_load"]["left"]["offered_per_second"] += 10
                arm["generator_load"]["right"]["offered_per_second"] -= 10
        with self.assertRaisesRegex(ValueError, "generator mix fixed"):
            benchmark.compare_load_sweep(lower + upper)


def paired_arm(arm, start):
    latency = 2 if arm == "protected" else 1
    return {
        "arm": arm, "build_id": "candidate" if arm == "protected" else "legacy",
        "fixture": {"axis": "roots", "root_count": 120001, "policy": "masked", "rule_count": 1},
        "topology_sha256": "topology", "replayer_sha256": "tool", "generator_hosts": ["lab1", "lab2"],
        "window_seconds": 1, "replicas": 1, "start_epoch_ns": start, "end_epoch_ns": start + 1_000_000_000,
        "generator_load": {"left": {"in_flight": 1}, "right": {"in_flight": 1}},
        "measurement": {
            "offered": 2, "offered_by_replica": {"0": 2}, "outcomes": {"matched": 2},
            "verified_throughput": 2, "successful_p50_ms": latency,
            "successful_p95_ms": latency, "successful_p99_ms": latency,
        },
    }


def scaling_series(shape, start):
    return [
        [
            paired_arm(arm, start + (block * 3 + slot) * 1_000_000_000) | {"fixture": shape}
            for slot, arm in enumerate(benchmark.ARMS)
        ]
        for block in range(6)
    ]


def load_series(rate, start):
    shape = {"axis": "roots", "root_count": 120001, "policy": "masked", "rule_count": 1}
    blocks = scaling_series(shape, start)
    for block in blocks:
        for arm in block:
            arm["offered_per_second"] = rate
            arm["generator_load"] = {
                "left": {"offered_per_second": rate // 2, "in_flight": 64, "timeout": 120},
                "right": {"offered_per_second": rate // 2, "in_flight": 64, "timeout": 120},
            }
            arm["measurement"].update(offered=rate, offered_by_replica={"0": rate},
                                      outcomes={"matched": rate}, verified_throughput=rate - 1)
    return blocks


if __name__ == "__main__":
    unittest.main()
