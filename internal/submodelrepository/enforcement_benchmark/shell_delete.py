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

"""Compare deleting a Shell as the catalog and its owned references grow."""

from functools import partial
from queue import SimpleQueue

from identity import b64
from run import prepare_read_companion, request, service, timings
from shell_benchmark import arguments, read_rule, run, seed_shells

PREFIX = "urn:benchmark:delete-shell:"
MEMBER_PREFIX = "urn:benchmark:delete-member:"


def seed_targets(cluster, axis, size, targets):
    roots = size if axis == "roots" else 4
    width = size if axis == "width" else 1
    with cluster.connect(axis) as conn:
        seed_shells(conn, roots)
        conn.run(
            """WITH added AS (
              INSERT INTO aas(id,aas_id,id_short)
                SELECT :roots+n,CAST(:prefix AS text)||n,'DeleteCandidate'
                FROM generate_series(1,CAST(:targets AS integer)) n RETURNING id
              ) INSERT INTO aas_payload(aas_id) SELECT id FROM added""",
            roots=roots,
            targets=targets,
            prefix=PREFIX,
        )
        conn.run(
            """INSERT INTO asset_information(asset_information_id,asset_kind,
                 global_asset_id)
               SELECT id,1,'urn:benchmark:delete-asset:'||id
               FROM aas WHERE id>:roots""",
            roots=roots,
        )
        conn.run(
            """WITH added AS (
              INSERT INTO submodel(submodel_identifier,id_short)
                SELECT CAST(:member AS text)||n,'Linked'||n
                FROM generate_series(1,CAST(:width AS integer)) n
                RETURNING id
              ) INSERT INTO submodel_payload(submodel_id) SELECT id FROM added""",
            member=MEMBER_PREFIX,
            width=width,
        )
        conn.run(
            """WITH added AS (
              INSERT INTO aas_submodel_reference(aas_id,position,type)
                SELECT a.id,ordinal-1,1 FROM aas a
                CROSS JOIN generate_series(1,CAST(:width AS integer)) ordinal
                WHERE a.id>:roots OR (a.id=1 AND ordinal=1)
                RETURNING id,position
              ) INSERT INTO aas_submodel_reference_key(reference_id,position,type,value)
                SELECT id,0,20,CAST(:member AS text)||(position+1) FROM added""",
            roots=roots,
            width=width,
            member=MEMBER_PREFIX,
        )
        conn.run(
            """INSERT INTO thumbnail_file_element(id,content_type,value)
               SELECT id,'image/png','thumbnail.png' FROM aas WHERE id>:roots""",
            roots=roots,
        )
        conn.run(
            """INSERT INTO thumbnail_file_data(id,file_oid)
                 SELECT id,lo_from_bytea(0,convert_to('thumbnail','UTF8'))
                 FROM aas WHERE id>:roots""",
            roots=roots,
        )
        for name in ("aas", "aas_submodel_reference", "aas_submodel_reference_key"):
            conn.run(f"ANALYZE public.{name}")
    return roots, width


def policy(profile, additional_rules):
    authorized = read_rule("deleter", "/shells/*")
    authorized["ACL"]["RIGHTS"] = ["DELETE"]
    authorized["FILTER"] = {
        "FRAGMENT": "$aas#submodels[]",
        "CONDITION": {"$boolean": False},
    }
    if profile == "conditional":
        authorized["FORMULA"] = {
            "$and": [
                authorized["FORMULA"],
                {"$eq": [{"$field": "$aas#idShort"}, {"$strVal": "DeleteCandidate"}]},
            ]
        }
    rules = [authorized]
    for index in range(additional_rules):
        decoy = read_rule(f"other-delete-{index}", "/shells/*")
        decoy["ACL"]["RIGHTS"] = ["DELETE"]
        rules.append(decoy)
    return {"AllAccessPermissionRules": {"rules": rules}}


class DeleteShells:
    """Supply one independently seeded resource per warm-up or measured DELETE."""

    def __init__(self, targets, timeout):
        self.targets = SimpleQueue()
        self.timeout = timeout
        for index in range(1, targets + 1):
            self.targets.put(PREFIX + str(index))

    def verified(self, port, token):
        path = "/shells/" + b64(self.targets.get_nowait().encode())
        status, body, elapsed, etag = request(
            port, token, "DELETE", path, timeout=self.timeout
        )
        if status != 204 or body or etag:
            raise RuntimeError(f"BENCH-SHELL-DELETE-HTTP {status}: {body[:200]!r}")
        return elapsed


def verify_deleted(cluster, axis, roots, width, thumbnails):
    with cluster.connect(axis) as conn:
        results = conn.run(
            """SELECT (SELECT count(*) FROM aas),
                (SELECT count(*) FROM submodel
                  WHERE starts_with(submodel_identifier,:member)),
                (SELECT count(*) FROM aas_submodel_reference_key
                  WHERE starts_with(value,:member)),
                (SELECT count(*) FROM pg_largeobject_metadata
                  WHERE oid=ANY(CAST(:thumbnails AS oid[])))""",
            member=MEMBER_PREFIX,
            thumbnails=thumbnails,
        )[0]
        if list(results) != [roots, width, 1, 0]:
            raise RuntimeError(
                f"BENCH-SHELL-DELETE-STATE unexpected stored state {results}"
            )
    return {
        "remaining_unrelated_shells": roots,
        "retained_members": width,
        "peer_references": 1,
    }


def measure(args, cluster, axis, issuer, roots, width):
    rules = policy(args.policy, args.additional_rules)
    with cluster.connect(axis) as conn:
        thumbnails = [
            row[0]
            for row in conn.run("SELECT file_oid::bigint FROM thumbnail_file_data")
        ]
    workload = DeleteShells(len(thumbnails), args.timeout)
    prepare_read_companion(args, cluster, axis, issuer, rules, axis, False)
    with service(args, cluster, axis, issuer, rules, axis, False) as port:
        token = issuer.token("deleter")
        results = [
            dict(
                axis=axis,
                roots=roots,
                owned_references=width,
                policy=args.policy,
                unrelated_rules=args.additional_rules,
                **timings(
                    port, token, workload, concurrency, args.samples, args.warmups
                ),
            )
            for concurrency in args.concurrency
        ]
    stored = verify_deleted(cluster, axis, roots, width, thumbnails)
    for result in results:
        result.update(committed_state=stored)
    return results


def configure(parser):
    parser.add_argument(
        "--service",
        choices=("aasenvironmentservice", "aasrepositoryservice"),
        default="aasrepositoryservice",
    )
    parser.add_argument(
        "--policy", choices=("claim", "conditional"), default="conditional"
    )
    parser.add_argument("--additional-rules", type=int, default=0)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=180)


def main():
    args = arguments("delete", configure=configure, description=__doc__)
    args.service_executable = args.service
    args.policy_scope = "submodelrepositoryservice"
    if min(args.additional_rules, args.warmups) < 0:
        raise ValueError(
            "BENCH-SHELL-DELETE-ARGS rule and warm-up counts must be nonnegative"
        )
    targets = (
        len(args.concurrency) * args.samples + sum(args.concurrency) * args.warmups
    )
    run(args, __file__, partial(seed_targets, targets=targets), measure, writer=True)


if __name__ == "__main__":
    main()
