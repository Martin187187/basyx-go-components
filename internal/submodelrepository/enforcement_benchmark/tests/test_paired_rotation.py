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

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import paired


class PairedRotationTest(unittest.TestCase):
    def test_recover_last_block_with_its_original_order(self):
        with tempfile.TemporaryDirectory() as working:
            root = Path(working)
            output = root / "recovery"
            arguments = [
                "paired.py",
                "--output", str(output),
                "--postgres-bin", str(root),
                "--legacy-source", str(root),
                "--legacy-bin", str(root),
                "--legacy-revision", "legacy",
                "--candidate-source", str(root),
                "--candidate-bin", str(root),
                "--candidate-revision", "candidate",
                "--blocks", "6",
                "--start-block", "6",
            ]
            arms = {
                name: str(output / f"block5-{name}" / "results.json")
                for name in ("control", "reference", "candidate")
            }
            with (
                patch.object(sys, "argv", arguments),
                patch.object(paired, "measure_block", return_value=arms) as measure,
                patch.object(paired, "run_logged") as compare,
            ):
                paired.main()

            measure.assert_called_once()
            self.assertEqual(measure.call_args.args[3:6], (("candidate", "reference", "control"), 5, 0))
            command = compare.call_args.args[0]
            self.assertEqual(command[2:6], ["--block", *arms.values()])
