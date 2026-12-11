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

"""Check that only comparable Submodel HTTP samples enter the release gate."""

from collections import Counter
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from compare import (
    full_page_returned_costs,
    full_page_width_costs,
    full_page_workloads,
    paired_cases,
    read_cost_summary,
)
from concept_collection import FIRST, TARGET, document_queries
from identity import b64
from run import timings
from submodel_full_list import (
    page_starts,
    page_window_fingerprint,
    plan_nodes,
    retained_timings,
)


class FullPageEvidenceTest(unittest.TestCase):
    def test_concept_document_query_fixtures_keep_membership_and_projection_distinct(self):
        queries = {
            name: operation
            for name, _, operation in document_queries(1, 120001, 16, 2)
        }
        visible = queries["query-visible-first"]
        masked = queries["query-masked-first"]
        projected = queries["query-filtered-projection"]
        self.assertEqual(visible.method, "POST")
        self.assertEqual(visible.want["paging_metadata"], {"cursor": b64(TARGET.encode())})
        self.assertEqual(masked.want, projected.want)
        self.assertNotIn("$filters", masked.body)
        self.assertIn("$filters", projected.body)
        self.assertEqual(projected.want["result"], [{"id": FIRST, "modelType": "ConceptDescription"}])
        self.assertEqual(queries["query-name-excluded"].want, {"paging_metadata": {}, "result": []})
        self.assertEqual(queries["query-exact-name"].want["result"][0]["id"], TARGET)
        self.assertEqual(queries["query-policy-name"].want, queries["query-exact-name"].want)

        dense = queries["query-dense-matches"].want
        identifiers = [row["id"] for row in dense["result"]]
        self.assertEqual(len(identifiers), 16)
        self.assertEqual(identifiers, sorted(identifiers))
        self.assertEqual(identifiers[0], FIRST)
        self.assertNotIn(TARGET, identifiers)
        self.assertEqual(dense["result"][1]["isCaseOf"][0]["keys"][0]["value"], "urn:related:-1")
        self.assertNotEqual(dense["paging_metadata"], {})

    def test_concept_document_query_small_dense_page_has_no_lookahead(self):
        _, _, dense = document_queries(1, 4, 16)[-1]
        self.assertEqual(dense.want["paging_metadata"], {})
        self.assertEqual(
            [row["id"] for row in dense.want["result"]],
            [FIRST, "urn:other:2", "urn:other:3"],
        )

    def test_paired_concept_queries_require_matching_projected_responses(self):
        row = {
            "axis": "roots",
            "roots": 120001,
            "references": 1,
            "returned": 16,
            "wire_bytes": 1000,
            "operation": "query-dense-matches",
            "service": "conceptdescriptionrepositoryservice",
            "dense_references": False,
            "dense_reference_width": 1,
            "etag": None,
            "policy_rules": 3,
            "policy_sha256": "policy",
            "request_sha256": "request",
            "response_sha256": "complete-document",
            "samples": 96,
            "concurrency": 8,
            "p50_ms": 1,
            "p95_ms": 2,
            "p99_ms": 3,
            "requests_per_second": 400,
        }
        envelope = {
            "complete": True,
            "fixed_policy": "concept-document-query",
            "postgres": "PostgreSQL 18",
            "platform": "local",
            "rows": [row],
        }
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / f"{index}.json" for index in range(3)]
            for path, engine in zip(paths, ("legacy", "legacy", "protected")):
                path.write_text(json.dumps(dict(envelope, engine=engine)))
            _, evidence, comparisons, _ = paired_cases(paths)
            self.assertEqual(len(evidence), 1)
            self.assertEqual(len(comparisons), 4)
            paths[2].write_text(json.dumps(dict(
                envelope, engine="protected", rows=[dict(row, response_sha256="changed")]
            )))
            with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-INPUT"):
                paired_cases(paths)
            paths[2].write_text(json.dumps(dict(
                envelope, engine="protected", rows=[dict(row, service="aasenvironmentservice")]
            )))
            with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-CASES"):
                paired_cases(paths)

    def test_traced_samples_are_ineligible_in_both_report_formats(self):
        for row in ({"database_trace": {}}, {"timing_traced": True}):
            with (
                self.subTest(row=row),
                self.assertRaisesRegex(ValueError, "BENCH-COMPARE-TRACE"),
            ):
                list(full_page_workloads([row]))

    def test_trace_collected_separately_and_positional_width(self):
        row = {
            "axis": "width",
            "root_count": 4,
            "layout": "range-list",
            "representation": "value",
            "service": "submodelrepositoryservice",
            "policy": "visible",
            "extent": "withoutBlobValue",
            "mixed_leaves": False,
            "property_value_bytes": 16,
            "limit": 1,
            "start": 1,
            "members_in_first_model": 120001,
            "properties_in_first_model": 0,
            "stored_properties": 3,
            "range_list_members": 120001,
            "returned_submodels": 1,
            "returned_elements": 120001,
            "response_bytes": 1719010,
            "rule_count": 1,
            "policy_sha256": "policy",
            "request_sha256": "request",
            "response_sha256": "response",
            "cursor": "continuation",
            "timing_traced": False,
            "database_trace": {"statements": []},
        }
        (case,) = full_page_workloads([row])
        self.assertEqual(case["size"], 120001)
        self.assertEqual(case["row_counts"][-1], 120001)
        self.assertIn("range-list", case["profile"].split("/"))
        self.assertIn("continuation", case["fixture_identity"])
        (large_page,) = full_page_workloads([dict(row, pagination_max_limit=120001)])
        self.assertIn("maxlimit120001", large_page["profile"].split("/"))
        replicated_row = dict(
            row,
            replicas=3,
            service_cores=2,
            connections_per_pool=12,
            samples=5,
            replica_samples=[3, 2, 0],
        )
        (replicated,) = full_page_workloads([replicated_row])
        self.assertNotEqual(case["profile"], replicated["profile"])
        self.assertIn("active2", replicated["profile"].split("/"))
        self.assertIn([3, 2, 0], replicated["fixture_identity"])
        with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-REPLICAS"):
            list(full_page_workloads([dict(replicated_row, replica_samples=[2, 2, 0])]))

    def test_retained_clients_warm_and_serve_using_their_own_connections(self):
        class RecordedPage:
            calls = []

            def verified(self, port, _token, connection):
                self.calls.append((port, connection))
                return 1.0

        page = RecordedPage()
        result = retained_timings(
            page, "token", [11, 12, 13], [(11, "a"), (12, "b"), (11, "c")], 3, 5
        )
        self.assertEqual(result["samples"], 5)
        self.assertEqual(result["durations_ms"], [1.0] * 5)
        self.assertEqual(result["replica_samples"], [3, 2, 0])
        self.assertEqual(Counter(page.calls), {(11, "a"): 3, (12, "b"): 3, (11, "c"): 2})

    def test_round_robin_reports_only_timed_requests_per_replica(self):
        hits = []

        def verify(port, _token):
            hits.append(port)
            return 1.0

        result = timings(
            11, "token", SimpleNamespace(verified=verify), 1, 5, 1, replicas=(12, 13)
        )
        self.assertEqual(Counter(hits), {11: 3, 12: 3, 13: 2})
        self.assertEqual(result["replica_samples"], [2, 2, 1])

    def test_trace_distinguishes_returned_rows_from_storage_rows_rejected(self):
        (node,) = plan_nodes(
            {
                "Node Type": "Bitmap Heap Scan",
                "Relation Name": "property_element",
                "Actual Rows": 1000,
                "Actual Loops": 1,
                "Rows Removed by Filter": 119001,
            }
        )
        self.assertEqual(node["actual_rows"], 1000)
        self.assertEqual(node["rows_removed_by_filter"], 119001)
        self.assertEqual(node["rows_removed_by_index_recheck"], 0)

    @staticmethod
    def width_measurements(timings, large_request="route"):
        cases = {}
        for size, elapsed in zip((10, 110), timings):
            run = {
                "layout": "collection",
                "properties_in_first_model": size,
                "root_count": 4,
                "request_sha256": "route" if size == 10 else large_request,
                "response_sha256": f"visible-{size}",
                "policy_sha256": "policy",
                "samples": 24,
                "p50_ms": elapsed,
                "p95_ms": elapsed,
                "p99_ms": elapsed,
            }
            cases["width", size, "visible", 1, 1] = (None, run)
        return cases

    def test_wide_visible_output_uses_added_latency_per_property(self):
        control = self.width_measurements((9, 18))
        reference = self.width_measurements((10, 20))
        candidate = self.width_measurements((1, 9))
        costs = full_page_width_costs(control, reference, candidate)
        key = (10, 110, "visible", 1, 1, "Property", "p95_ms")
        self.assertEqual(costs[key], (90, 100, 80))
        result = read_cost_summary(key, [costs[key]] * 6)
        self.assertEqual(result["median_difference_95_interval"], [-20, -20])
        self.assertEqual(
            result["versus_legacy_marginal_cost"], "no greater marginal cost"
        )

    def test_changing_http_target_cannot_supply_a_width_slope(self):
        cases = self.width_measurements((2, 4), large_request="other-route")
        self.assertEqual(full_page_width_costs(cases, cases, cases), {})

    def test_fixture_member_count_must_match_the_width_axis(self):
        cases = self.width_measurements((2, 4))
        cases["width", 110, "visible", 1, 1][1]["properties_in_first_model"] = 100
        with self.assertRaisesRegex(ValueError, "BENCH-COMPARE-MEMBERS"):
            full_page_width_costs(cases, cases, cases)

    @staticmethod
    def returned_measurements(
        timings, *, last_start=1, last_count=101, last_roots=120001, last_window="window"
    ):
        cases = {}
        for limit, start, count, roots, window, latency in zip(
            (1, 101), (1, last_start), (1, last_count), (120001, last_roots),
            ("window", last_window), timings,
        ):
            run = {
                "representation": "full", "layout": "flat", "level": "deep",
                "extent": "withoutBlobValue", "service": "submodelrepositoryservice",
                "policy": "visible", "mixed_leaves": False, "start": start, "limit": limit,
                "root_count": roots, "stored_properties": roots, "properties_in_first_model": 1,
                "property_value_bytes": 16, "samples": 24, "policy_sha256": "rule",
                "returned_submodels": count,
                "page_window_sha256": window,
                "p50_ms": latency, "p95_ms": latency, "p99_ms": latency,
            }
            cases["roots", roots, f"limit{limit}", 1, 4] = (None, run)
        return cases

    def test_returned_cost_uses_observed_full_page_growth(self):
        control = self.returned_measurements((9, 18))
        reference = self.returned_measurements((10, 20))
        candidate = self.returned_measurements((1, 9))
        costs = full_page_returned_costs(control, reference, candidate)
        self.assertEqual(len(costs), 3)
        for key, observed in costs.items():
            self.assertEqual(key[:2], (1, 101))
            self.assertEqual(key[5], "Submodel")
            self.assertEqual(observed, (90, 100, 80))

    def test_returned_cost_requires_a_fixed_anchor_and_fixture(self):
        for options in (
            {"last_start": 102}, {"last_count": 100}, {"last_roots": 1000},
            {"last_window": "other-filter"}, {"last_window": None},
        ):
            with self.subTest(options=options):
                cases = self.returned_measurements((1, 9), **options)
                self.assertEqual(full_page_returned_costs(cases, cases, cases), {})

    def test_returned_page_request_fingerprint_ignores_only_limit(self):
        original = "/submodels?cursor=abc&limit=1&level=deep"
        same_window = "/submodels?cursor=abc&limit=1000&level=deep"
        other_window = "/submodels?cursor=xyz&limit=1000&level=deep"
        other_level = "/submodels?cursor=abc&limit=1000&level=core"
        fingerprint = page_window_fingerprint(original)
        self.assertEqual(fingerprint, page_window_fingerprint(same_window))
        self.assertNotEqual(fingerprint, page_window_fingerprint(other_window))
        self.assertNotEqual(fingerprint, page_window_fingerprint(other_level))

    def test_returned_cost_requires_same_replica_distribution(self):
        cases = self.returned_measurements((1, 9))
        first, second = [row for _, row in cases.values()]
        first.update(replicas=3, replica_samples=[8, 8, 8])
        second.update(replicas=3, replica_samples=[6, 8, 10])
        self.assertEqual(full_page_returned_costs(cases, cases, cases), {})

    def test_fixed_continuation_deduplicates_an_existing_start(self):
        args = SimpleNamespace(continuation_start=101, late_cursor=True)
        self.assertEqual(page_starts(args, 1000, 100), [1, 101, 900])
        self.assertEqual(page_starts(args, 1000, 50), [1, 51, 101, 950])
