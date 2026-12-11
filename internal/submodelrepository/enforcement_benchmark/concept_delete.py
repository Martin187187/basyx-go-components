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

from concept_create import ROUTE, policy
from concept_description_identifiers import TARGET, seed
from identity import b64
from run import prepare_read_companion, request, service, timings
from shell_benchmark import arguments, run


class ConceptDelete:
    def __init__(self, ids):
        self.targets = iter(ids)

    def verified(self, port, token):
        path = ROUTE + "/" + b64(next(self.targets).encode())
        status, body, elapsed, etag = request(
            port, token, "DELETE", path, headers={"If-Match": "*"}, timeout=180
        )
        if (status, body, etag) != (204, b"", None):
            raise RuntimeError(
                f"BENCH-DELETECD-RESPONSE unexpected HTTP {status}: {body[:500]!r}"
            )
        return elapsed


def targets(conn, prefix, count, width):
    ids = [f"{prefix}{i}" for i in range(count)]
    conn.run(
        """WITH copies AS (
            INSERT INTO concept_description(id,id_short,data)
            SELECT id,'Allowed',cd.data||jsonb_build_object('id',id,'idShort','Allowed')
            FROM unnest(CAST(:ids AS text[])) batch(id) CROSS JOIN
                 (SELECT data FROM public.concept_description WHERE id=:template) cd
            RETURNING id)
        INSERT INTO resource_revision(kind,identifier,revision) SELECT 'conceptDescription',id,1 FROM copies
        ON CONFLICT (kind,identifier) DO NOTHING""",
        ids=ids,
        template=TARGET,
    )
    actual = conn.run(
        """SELECT count(*) FROM concept_description WHERE id=ANY(CAST(:ids AS text[]))
         AND data->>'id'=id AND jsonb_array_length(data->'isCaseOf')=:width""",
        ids=ids,
        width=width,
    )[0][0]
    if actual != count:
        raise RuntimeError("BENCH-DELETECD-FIXTURE incorrect target width")
    return ids


def verify_commit(conn, ids):
    counts = conn.run(
        """SELECT (SELECT count(*) FROM concept_description WHERE id=ANY(CAST(:ids AS text[]))),
         (SELECT count(*) FROM resource_revision WHERE kind='conceptDescription' AND identifier=ANY(CAST(:ids AS text[])))""",
        ids=ids,
    )[0]
    if list(counts) != [0, len(ids)]:
        raise RuntimeError(
            f"BENCH-DELETECD-COMMIT incorrect remaining documents and revisions {counts}"
        )


def evidence(args, cluster, axis, issuer, roots, width):
    rows = []
    for profile in args.profile:
        rules = policy(profile, rights=("DELETE",), route=ROUTE + "/*")
        label = "delete-" + axis + "-" + profile
        prepare_read_companion(args, cluster, axis, issuer, rules, label, False)
        author, outsider = issuer.token("author"), issuer.token("ungranted")
        with service(args, cluster, axis, issuer, rules, label, False) as port:
            for clients in args.concurrency:
                with cluster.connect(axis) as conn:
                    ids = targets(
                        conn,
                        f"urn:delete:{profile}-{clients}:",
                        args.samples + clients,
                        width,
                    )
                path = ROUTE + "/" + b64(ids[0].encode())
                for token, match, expected in (
                    (outsider, "*", 403),
                    (author, '"stale"', 412),
                ):
                    status, body, _, _ = request(
                        port, token, "DELETE", path, headers={"If-Match": match}
                    )
                    if status != expected:
                        raise RuntimeError(
                            f"BENCH-DELETECD-PRECONDITION expected {expected}, got {status}: {body[:500]!r}"
                        )
                measured = timings(
                    port, author, ConceptDelete(ids), clients, args.samples, 1
                )
                with cluster.connect(axis) as conn:
                    verify_commit(conn, ids)
                status, body, _, _ = request(
                    port, author, "DELETE", path, headers={"If-Match": "*"}
                )
                if status != 404:
                    raise RuntimeError(
                        f"BENCH-DELETECD-MISSING expected 404, got {status}: {body[:500]!r}"
                    )
                rows.append(
                    dict(
                        axis=axis,
                        background_roots=roots,
                        references_per_deleted_root=width,
                        policy=profile,
                        rules=len(rules["AllAccessPermissionRules"]["rules"]),
                        deleted=len(ids),
                        **measured,
                    )
                )
    return rows


if __name__ == "__main__":
    args = arguments(
        "delete",
        profiles=("claim", "field", "many"),
        description="Compare real Concept Description deletions by policy, stored reference width and database size.",
    )
    run(
        args,
        __file__,
        seed,
        evidence,
        dependencies=(
            "concept_create.py",
            "concept_description_identifiers.py",
            "identifier_benchmark.py",
        ),
        writer=True,
    )
