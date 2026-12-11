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

import json
from functools import partial

from identity import b64
from identifier_benchmark import equals, measure_pages, reference_page as model_reference_page
from shell_benchmark import TARGET, arguments, read_rule, run
from shell_identifier_page import RELATIONS, seed

ROUTE = "/shells/$reference"


reference_page = partial(model_reference_page, ROUTE, "AssetAdministrationShell")


def cases(roots, width):
    ids = sorted([f"urn:benchmark:other:{i}" for i in range(1, roots)] + [TARGET])
    label = b64(json.dumps({"name":"serial", "value":f"S{width}"}, separators=(",", ":")).encode())
    return [("first", "reader", reference_page(ids[:2], ids[2])),
            ("next", "reader", reference_page(ids[2:4], ids[4] if len(ids)>4 else None, cursor=ids[2])),
            ("out-of-selection", "reader", reference_page([TARGET], cursor=ids[1], idShort=f"Shell{roots}")),
            ("specific-asset", "reader", reference_page([TARGET], assetIds=label)),
            ("row-formula", "selected", reference_page([TARGET]))]


def evidence(args, cluster, axis, issuer, roots, width):
    selected = read_rule("selected", ROUTE)
    selected["FORMULA"] = {"$and":[selected["FORMULA"], equals("$aas#assetInformation.globalAssetId", f"urn:benchmark:asset:{roots}")]}
    policy = {"AllAccessPermissionRules": {"rules":[read_rule("reader", ROUTE), selected]}}
    return measure_pages(args, cluster, axis, issuer, roots, width, cases(roots,width), policy, ROUTE, "list_shell_references", RELATIONS, ("aas_payload",))


if __name__ == "__main__":
    run(arguments("shell-reference-list"), __file__, seed, evidence, dependencies=("identifier_benchmark.py","shell_identifier_page.py"))
