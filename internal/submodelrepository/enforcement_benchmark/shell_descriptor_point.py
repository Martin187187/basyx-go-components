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

import gzip
import json
from identity import b64
from identifier_benchmark import measure_pages
from run import Read
from shell_benchmark import arguments, read_rule, run
from shell_descriptor_identifiers import RELATIONS, TARGET, seed

PATH = "/shell-descriptors/" + b64(TARGET.encode())


def measure_descriptor(args, cluster, axis, issuer, roots, width):
    visible = read_rule("reader", "/shell-descriptors/*")
    masked = read_rule("masked", "/shell-descriptors/*")
    masked["FILTER"] = {"FRAGMENT": "$aasdesc#submodelDescriptors[]", "CONDITION": {"$boolean": False}}
    policy = {"AllAccessPermissionRules": {"rules": [visible, masked]}}
    header = {"id": TARGET, "idShort": "Target", "globalAssetId": f"urn:asset:{roots}"}
    children = [{"id": f"urn:embedded:{i}", "idShort": "Member"} for i in range(1, width + 1)]
    full = {**header, "submodelDescriptors": children}

    def profile(label, actor, expected, skipped=(), limits=None, nested=True):
        return measure_pages(
            args, cluster, axis, issuer, roots, width, [(label, actor, Read("GET", PATH, None, expected))],
            policy, PATH, "read_shell_descriptor", RELATIONS, skipped,
            plan_limits=limits, capture_wire_cache=True, nested_trace=nested,
        )

    records = profile("hidden-children", "masked", header, skipped=("submodel_descriptor",))
    # Nested statement logging grows with every visible member. Keep complete nested plans on the
    # small profile and use the outer projection plan for the one intentionally unpaged wide read.
    records.extend(profile("visible", "reader", full, limits={"descriptor_payload": width + 32, "submodel_descriptor": width + 32}, nested=width <= 1000))
    return records


if __name__ == "__main__":
    opts = arguments("shell-descriptor-point", description="Measure an addressed Shell Descriptor by root count and embedded width.")
    run(opts, __file__, seed, measure_descriptor, dependencies=("identifier_benchmark.py", "shell_descriptor_identifiers.py"))
