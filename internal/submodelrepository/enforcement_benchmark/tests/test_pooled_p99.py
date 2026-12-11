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

"""Check the offline tail report with archived read and write fixtures."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from pooled_p99 import analyze, nearest_rank_p99


def archived_arm(group, durations, *, create=False, size=120001):
    is_legacy = group != "candidate"
    ordered = sorted(durations)
    report = {
        "complete": True,
        "engine": "legacy" if is_legacy else "protected",
        "revision": "pinned" if is_legacy else "candidate",
        "binaries": {"service": "pinned-binary" if is_legacy else "candidate-binary"},
        "postgres": "PostgreSQL 18",
        "platform": "test fixture",
        "harness": {"inputs_sha256": "matched-harness"},
        "warmups": 1,
    }
    run = {
        "samples": len(durations),
        "concurrency": 1,
        "p50_ms": ordered[0],
        "p95_ms": ordered[-1],
        "p99_ms": ordered[nearest_rank_p99(len(ordered)) - 1],
        "requests_per_second": 1.0,
        "durations_ms": durations,
    }
    if create:
        report["workloads"] = [
            {
                "axis": "flat",
                "size": size,
                "profile": "masked",
                "rules": 1,
                "operation": "create",
                "row_counts": {"verified_new_properties": size * len(durations)},
                "request_sha256": f"submitted-{size}",
                "response_sha256": f"created-{size}",
                "policy_sha256": "create-policy",
                "runs": [run],
            }
        ]
    else:
        report["fixed_policy"] = "full-list"
        report["rows"] = [
            {
                "axis": "roots",
                "root_count": size,
                "properties_in_first_model": 1,
                "stored_properties": size,
                "layout": "flat",
                "representation": "full",
                "extent": "withoutBlobValue",
                "mixed_leaves": False,
                "property_value_bytes": 16,
                "limit": 1,
                "start": 1,
                "policy": "masked",
                "rule_count": 1,
                "service": "submodelrepositoryservice",
                "returned_submodels": 1,
                "returned_elements": 1,
                "response_bytes": 300,
                "policy_sha256": "read-policy",
                "request_sha256": "read-request",
                "response_sha256": "read-response",
                "etag": '"unchanged"',
                **run,
            }
        ]
    return report


class PooledP99Test(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write_block(self, number, times, *, create=False, sizes=(120001, 120001, 120001)):
        paths = []
        for group, values, size in zip(("control", "reference", "candidate"), times, sizes):
            path = self.root / f"block{number}-{group}"
            report = archived_arm(group, values, create=create, size=size)
            if create:
                path = path.with_suffix(".json.gz")
                with gzip.open(path, "wt", encoding="utf-8") as stream:
                    json.dump(report, stream)
            else:
                path.mkdir()
                (path / "results.json").write_text(json.dumps(report), encoding="utf-8")
            paths.append(path)
        return paths

    def test_pooled_lower_p99_preserves_existing_inconclusive_block_verdict(self):
        blocks = [
            self.write_block(0, [[1.0] * 49 + [end] for end in (10.0, 10.0, 8.0)]),
            self.write_block(1, [[1.0] * 49 + [end] for end in (11.0, 11.0, 30.0)]),
        ]
        report = analyze(blocks)
        (case,) = report["cases"]
        self.assertEqual(report["pooled_qualification"], "supplemental only")
        self.assertTrue(case["block_p99"]["is_maximum"])
        self.assertEqual(case["block_p99"]["comparison"]["versus_legacy"], "inconclusive")
        pooled = case["pooled_empirical_p99"]
        self.assertEqual((pooled["samples_per_engine"], pooled["nearest_rank"]), (100, 99))
        self.assertFalse(pooled["is_maximum"])
        self.assertEqual(pooled["candidate_over_legacy"], 0.8)

    def test_gzip_create_inputs_label_a_short_pooled_maximum(self):
        block = self.write_block(0, [[1.0, 2.0]] * 3, create=True)
        (case,) = analyze([block])["cases"]
        self.assertEqual(case["block_p99"]["comparison"]["size"], 120001)
        self.assertTrue(case["pooled_empirical_p99"]["is_maximum"])

    def test_mixed_create_sizes_and_reused_arms_are_refused(self):
        mixed = self.write_block(0, [[1.0]] * 3, create=True, sizes=(1000, 1000, 120001))
        with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-CASES"):
            analyze([mixed])
        with self.assertRaisesRegex(ValueError, "BENCH-POOLED-BLOCK"):
            analyze([[mixed[0]] * 3])

    def test_recorded_sample_count_must_match_raw_values(self):
        block = self.write_block(0, [[1.0, 2.0]] * 3, create=True)
        with gzip.open(block[2], "rt", encoding="utf-8") as stream:
            candidate = json.load(stream)
        candidate["workloads"][0]["runs"][0]["durations_ms"].pop()
        with gzip.open(block[2], "wt", encoding="utf-8") as stream:
            json.dump(candidate, stream)
        with self.assertRaisesRegex(ValueError, "BENCH-POOLED-SAMPLES"):
            analyze([block])
