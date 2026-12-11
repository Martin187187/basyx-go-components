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

"""Exercise the scaling decision independently of machine timings."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from create_cost import compare_sizes
from interleaved_create import measure_block


class CreateClockRecoveryTest(unittest.TestCase):
    def test_interrupted_block_can_repeat_all_arms(self):
        with tempfile.TemporaryDirectory() as working:
            root = Path(working)
            for size in (2, 4):
                (root / f"size-{size}").mkdir()
            args = SimpleNamespace(
                previous=None, legacy=(root, root, "legacy"),
                candidate=(root, root, "candidate"), postgres_bin=root,
                sizes=(2, 4), concurrency=1, blocks=1, samples=2,
                seed_properties=10, request_timeout=5, rules=1,
                policy="masked", shapes=["flat"],
            )
            commands, host, attempts = [], [], []

            def run_arm(_, output, __, ___):
                output.mkdir()
                output.with_suffix(".log").write_text("fixture")
                attempts.append(output)
                return {"clock_consistent": len(attempts) != 2}

            with patch("interleaved_create.run_arm", run_arm):
                self.assertFalse(measure_block(args, root, root, 0, 0, {}, commands, host))
                self.assertTrue(measure_block(args, root, root, 0, 1, {}, commands, host))

            self.assertEqual(len(attempts), 8)
            self.assertEqual(attempts[:2], attempts[2:4])
            archived = root / "discarded" / "block0-attempt0"
            self.assertEqual(len(list(archived.glob("size-*/*.log"))), 2)
            self.assertEqual(sum(row["attempt"] == 1 for row in host), 6)


def arm(size, group):
    legacy = group in ("reference", "control")
    latency = {1000: 10, 2000: 110}[size] if legacy else {1000: 5, 2000: 95}[size]
    run = dict(
        samples=2,
        concurrency=1,
        p50_ms=latency,
        p95_ms=latency + 1,
        p99_ms=latency + 1,
        requests_per_second=1000 / latency,
    )
    case = dict(
        axis="flat",
        size=size,
        profile="masked",
        operation="create",
        rules=1,
        denied_status=403,
        runs=[run],
        row_counts={"existing": 10, "verified_new_properties": 2 * size},
        policy_sha256="policy",
        response_sha256=f"expected-{size}",
    )
    return dict(
        complete=True,
        engine="legacy" if legacy else "guarded",
        revision="a" if legacy else group,
        binaries=["same"] if legacy else [group],
        seed_properties=10,
        samples=2,
        first_post_property_counts=[1],
        request_timeout_seconds=30,
        postgres="pg",
        platform="platform",
        warmups=1,
        recording="off",
        control_grants="pinned" if legacy else "guarded",
        controller_mode="follower",
        harness={"inputs_sha256": "matched-harness"},
        workloads=[case],
    )


class CreateCostTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.sizes = (1000, 2000)
        self.inputs = [Path(folder.name) / str(size) for size in self.sizes]
        for size, data in zip(self.sizes, self.inputs):
            for block in range(6):
                for group in ("control", "reference", "previous", "candidate"):
                    path = data / f"block{block}-{group}" / "results.json"
                    path.parent.mkdir(parents=True)
                    path.write_text(json.dumps(arm(size, group)))

    def test_lower_incremental_cost_with_higher_percentage_growth(self):
        result = compare_sizes(self.sizes, self.inputs)
        self.assertTrue(
            all(c["versus_legacy"] == "no slower" for c in result["absolute"])
        )
        self.assertEqual(len(result["absolute"]), 2 * 2 * 4)
        self.assertTrue(
            all(c["median_ratio"] > 1 for c in result["descriptive_relative_growth"])
        )
        for case in result["marginal_cost"]:
            self.assertIn(case["metric"], ("p50_ms", "p95_ms", "p99_ms"))
            self.assertEqual(
                case["versus_legacy_marginal_cost"], "no greater marginal cost"
            )
            self.assertEqual(case["median_difference_95_interval"], [-10, -10])
            self.assertEqual(case["control_median_difference_95_interval"], [0, 0])
        for case in result["candidate_to_previous_marginal_cost"]:
            self.assertEqual(case["median_difference_95_interval"], [0, 0])

    def test_unverified_row_count_is_rejected(self):
        changed = arm(2000, "candidate")
        changed["workloads"][0]["row_counts"]["verified_new_properties"] -= 1
        (self.inputs[1] / "block0-candidate/results.json").write_text(
            json.dumps(changed)
        )
        with self.assertRaisesRegex(ValueError, "BENCH-CREATE-ROWS"):
            compare_sizes(self.sizes, self.inputs)

    def test_different_response_cannot_be_compared(self):
        changed = arm(2000, "candidate")
        changed["workloads"][0]["response_sha256"] = "different"
        (self.inputs[1] / "block0-candidate/results.json").write_text(
            json.dumps(changed)
        )
        with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-INPUT"):
            compare_sizes(self.sizes, self.inputs)
