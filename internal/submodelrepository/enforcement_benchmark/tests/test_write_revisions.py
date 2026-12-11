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

import unittest
from unittest.mock import patch

from compare import named_write_width_costs
from fixture import MODEL
from mutation import StringPatch, WriteRevisions


class WriteRevisionTest(unittest.TestCase):
    def test_completion_order_does_not_replace_latest_committed_write(self):
        receipt = WriteRevisions(MODEL)
        receipt.add("later commit", receipt.etag(9))
        receipt.add("slower response", receipt.etag(5))
        self.assertEqual(receipt.check(3, 9, "later commit")["verified_successes"], 2)
        with self.assertRaisesRegex(RuntimeError, "BENCH-WRITE-COMMITTED"):
            receipt.check(3, 9, "slower response")

    def test_validators_have_exact_resource_binding_and_unique_revisions(self):
        receipt = WriteRevisions(MODEL)
        receipt.add("valid", receipt.etag(9))
        with self.assertRaisesRegex(RuntimeError, "BENCH-WRITE-REVISION"):
            receipt.add("duplicate revision", receipt.etag(9))
        wrong = WriteRevisions("another-model")
        with self.assertRaisesRegex(RuntimeError, "BENCH-WRITE-ETAG"):
            receipt.add("wrong target", wrong.etag(10))
        with self.assertRaisesRegex(RuntimeError, "BENCH-WRITE-COMMITTED"):
            receipt.check(9, 9, "valid")

    @patch("mutation.stored_state")
    def test_untimed_diagnostic_cannot_satisfy_measured_phase(self, stored):
        receipt = WriteRevisions(MODEL)
        stored.side_effect = [("original", 1), ("timed-1", 4), ("timed-1", 4), ("trace-1", 7)]
        revisions = iter((4, 7))

        def request(*_):
            return 204, b"", 1.0, receipt.etag(next(revisions))

        timed = StringPatch(request, "/property", "timed", None, "width", "off")
        timed.verified(0, "actor")
        measured = timed.check_committed()
        diagnostic = StringPatch(request, "/property", "trace", None, "width", "off")
        diagnostic.verified(0, "actor")
        traced = diagnostic.check_committed()
        self.assertEqual((measured["revision_before"], measured["revision_after"]), (1, 4))
        self.assertEqual((traced["revision_before"], traced["revision_after"]), (4, 7))
        self.assertNotEqual(measured["value_sha256"], traced["value_sha256"])


class NamedWriteScalingTest(unittest.TestCase):
    def test_computes_added_microseconds_per_property_from_paired_sizes(self):
        def arm(low, high):
            sizes = {8: low, 120001: high}
            return {("width", n, "Collection", 3, 1): (None, {
                "named_write_members": n, "named_write_policy": "same-rule", "samples": 3,
                "named_write_warmups": 1, **dict.fromkeys(("p50_ms", "p95_ms", "p99_ms"), latency),
            }) for n, latency in sizes.items()}

        costs = named_write_width_costs(arm(1.0, 6.0), arm(1.0, 8.0), arm(1.0, 4.0))
        self.assertEqual(len(costs), 3)
        point = costs[(8, 120001, "Collection", 3, 1, "Property", "p50_ms")]
        self.assertEqual(point, tuple((high - 1.0) * 1000 / (120001 - 8) for high in (6.0, 8.0, 4.0)))
