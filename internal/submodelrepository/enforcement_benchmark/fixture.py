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

import contextlib
import json
import os
import secrets
import shlex
import socket
import subprocess
import time

from pg8000.native import Connection

MODEL = "urn:basyx:benchmark:model:1"
PROPERTY = "Reading"
VALUE = "benchmark-value"


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_ready(process, port, log):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"BENCH-SERVICE-EXIT see {log}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"BENCH-SERVICE-READINESS see {log}")


@contextlib.contextmanager
def running_service(executable, source, env, port, path):
    with path.open("wb") as log:
        process = subprocess.Popen(
            [executable],
            cwd=source,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            wait_ready(process, port, path)
            yield process.pid
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


class Cluster:
    def __init__(self, work, postgres_bin, *, statement_statistics=False):
        self.statement_statistics = statement_statistics
        self.work = work
        self.bin = postgres_bin
        self.data = work / "data"
        self.log = work / "postgres.log"
        self.port = available_port()
        self.password = secrets.token_hex(20)
        self.login_passwords = {"bench": self.password}

    def create_login(self, conn, login):
        password = secrets.token_hex(24)
        conn.run(f"CREATE ROLE {login} LOGIN PASSWORD '{password}'")
        self.login_passwords[login] = password

    @contextlib.contextmanager
    def connect(self, database):
        conn = Connection(
            user="bench",
            host="127.0.0.1",
            port=self.port,
            database=database,
            password=self.password,
            timeout=300,
        )
        try:
            yield conn
        finally:
            conn.close()

    def dsn(self, database, user="bench"):
        return f"postgres://{user}:{self.login_passwords[user]}@127.0.0.1:{self.port}/{database}?sslmode=disable"

    def restart(self):
        subprocess.run(
            [
                self.bin / "pg_ctl",
                "-D",
                self.data,
                "-w",
                "-l",
                self.log,
                "restart",
                "-m",
                "fast",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=60,
        )

    def install_cache_probe(self, database):
        with self.connect(database) as conn:
            available = conn.run(
                "SELECT EXISTS(SELECT FROM pg_available_extensions WHERE name='pg_buffercache')"
            )[0][0]
            if available:
                conn.run("CREATE EXTENSION IF NOT EXISTS pg_buffercache")
            return available

    def cache_state(self, database, instrumented):
        with self.connect(database) as conn:
            started = conn.run("SELECT pg_postmaster_start_time()::text")[0][0]
            if not instrumented:
                return {"postmaster_started": started, "core_buffer_pages": None}
            pages = conn.run("""
                WITH roots AS (SELECT oid,reltoastrelid FROM pg_class
                      WHERE relnamespace='public'::regnamespace AND relname IN ('submodel','submodel_element','property_element',
                         'submodel_payload','submodel_element_payload','property_element_payload','resource_revision')),
                  data AS (SELECT oid FROM roots UNION ALL SELECT reltoastrelid FROM roots WHERE reltoastrelid<>0),
                  relations AS (SELECT oid FROM data UNION ALL SELECT indexrelid FROM pg_index WHERE indrelid IN (SELECT oid FROM data)),
                  files AS (SELECT pg_relation_filenode(oid) AS filenode FROM relations)
                SELECT count(*) FROM pg_buffercache b JOIN files f ON f.filenode=b.relfilenode
                 WHERE b.reldatabase=(SELECT oid FROM pg_database WHERE datname=current_database()) AND b.relforknumber=0
            """)[0][0]
            return {"postmaster_started": started, "core_buffer_pages": pages}

    def _postgres_environment(self):
        with self.connect("postgres") as connection:
            version, encoding, collate, ctype = connection.run(
                """SELECT version(), pg_encoding_to_char(encoding), datcollate, datctype
                   FROM pg_database WHERE datname=current_database()"""
            )[0]
        if (encoding, collate, ctype) != ("UTF8", "C", "C"):
            raise RuntimeError(f"BENCH-CLUSTER-TEXT unexpected encoding or locale {encoding}/{collate}/{ctype}")
        return {"postgres": version, "postgres_text": {"encoding": encoding, "collation": collate, "ctype": ctype}}

    @contextlib.contextmanager
    def running(self):
        password_file = self.work / "password"
        password_file.write_text(self.password)
        password_file.chmod(0o600)
        subprocess.run(
            [
                self.bin / "initdb",
                "-D",
                self.data,
                "-U",
                "bench",
                "--pwfile",
                password_file,
                "--auth-host=scram-sha-256",
                "--auth-local=trust",
                "--locale=C",
                "--encoding=UTF8",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        password_file.unlink()
        settings = [
            "-p",
            str(self.port),
            "-h",
            "127.0.0.1",
            "-k",
            str(self.work),
            "-c",
            "shared_buffers=128MB",
            "-c",
            "log_line_prefix=%u@%d %a [%p] ",
        ]
        if self.statement_statistics:
            settings.extend(
                [
                    "-c",
                    "shared_preload_libraries=pg_stat_statements",
                    "-c",
                    "pg_stat_statements.track=all",
                    "-c",
                    "log_parameter_max_length_on_error=0",
                    "-c",
                    "log_lock_waits=on",
                    "-c",
                    "deadlock_timeout=5ms",
                ]
            )
        ctl = [self.bin / "pg_ctl", "-D", self.data, "-w"]
        subprocess.run(
            [*ctl, "start", "-l", self.log, "-o", shlex.join(settings)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        try:
            self.environment = self._postgres_environment()
            yield self
        finally:
            subprocess.run(
                [*ctl, "stop", "-m", "fast"], check=True, stdout=subprocess.DEVNULL
            )


def has_inline_owner(conn, relation, column="policy_submodel_id"):
    return conn.run(
        """
        SELECT EXISTS (SELECT FROM pg_attribute WHERE attrelid=CAST(:relation AS regclass)
            AND attname=:column AND attnotnull)
    """,
        relation=relation,
        column=column,
    )[0][0]


def extend_roots(conn, start, stop, properties_per_root, owners):
    conn.run(
        f"""
        WITH added AS (
            INSERT INTO submodel (submodel_identifier, id_short)
            SELECT 'urn:basyx:benchmark:model:' || n, 'Model' || n
            FROM generate_series(CAST(:start AS integer), CAST(:stop AS integer)) AS n
            RETURNING id
        ), root_payloads AS (
            INSERT INTO submodel_payload (submodel_id) SELECT id FROM added
        ), property_names AS (
            SELECT CASE WHEN n = 1 THEN 'Reading' ELSE 'Other' || n END AS name
            FROM generate_series(1, CAST(:properties_per_root AS integer)) AS n
        ), leaves AS (
            INSERT INTO submodel_element (submodel_id, id_short, model_type, idshort_path, depth)
            SELECT id, name, 11, name, 0 FROM added CROSS JOIN property_names
            RETURNING id,submodel_id
        )
        INSERT INTO property_element (id, value_type, value_text{owners[0]})
        SELECT id, 24, :value{owners[1]} FROM leaves
    """,
        start=start,
        stop=stop,
        properties_per_root=properties_per_root,
        value=VALUE,
    )


def extend_width(conn, start, stop, owners):
    if start == 1:
        conn.run(
            """WITH root AS (
                   INSERT INTO submodel (submodel_identifier, id_short) VALUES (:model, 'Model1') RETURNING id
               ) INSERT INTO submodel_payload (submodel_id) SELECT id FROM root""",
            model=MODEL,
        )
    conn.run(
        f"""
        WITH names AS (
            SELECT CASE WHEN n = 1 THEN 'Reading' ELSE 'Other' || n END AS name
            FROM generate_series(CAST(:start AS integer), CAST(:stop AS integer)) AS n
        ), leaves AS (
            INSERT INTO submodel_element (submodel_id, id_short, model_type, idshort_path, depth)
            SELECT sm.id, name, 11, name, 0 FROM names
            CROSS JOIN submodel sm WHERE sm.submodel_identifier = :model
            RETURNING id,submodel_id
        )
        INSERT INTO property_element (id, value_type, value_text{owners[0]})
        SELECT id, 24, :value{owners[1]} FROM leaves
    """,
        start=start,
        stop=stop,
        model=MODEL,
        value=VALUE,
    )


def seed_collection(conn, children, value):
    conn.run(
        """
        WITH root AS (
          INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,depth)
          SELECT id,'Collection','Collection',10,0 FROM submodel WHERE submodel_identifier=:model
          RETURNING submodel_id,id
        ), leaves AS (
          INSERT INTO submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position,depth)
          SELECT r.submodel_id,r.id,'Child'||n,'Collection.Child'||n,11,n,1
            FROM root r CROSS JOIN generate_series(1,CAST(:children AS integer)) n
          RETURNING id
        )
        INSERT INTO property_element(id,value_type,value_text)
        SELECT id,24,:value FROM leaves
    """,
        model=MODEL,
        children=children,
        value=value,
    )


def grow_supplemental_keys(cluster, axis, previous, size, skew):
    with cluster.connect(axis) as conn:
        conn.run("SET enable_seqscan=off")
        wide = """
            SELECT s.id,n FROM public.submodel s
            CROSS JOIN generate_series(CAST(:start AS integer),CAST(:stop AS integer)) n
            WHERE s.submodel_identifier=:model"""
        roots = """
            SELECT s.id,1 FROM generate_series(CAST(:start AS integer),CAST(:stop AS integer)) n
            JOIN public.submodel s ON s.submodel_identifier='urn:basyx:benchmark:model:'||n"""
        owners = wide if axis == "width" else roots
        extra = skew and axis == "roots"
        if extra:
            owners += " UNION ALL SELECT id,n+1 FROM (" + wide + ") w(id,n)"
        explicit_owner = has_inline_owner(
            conn, "public.submodel_supplemental_semantic_id_reference_key"
        )
        column, source = (
            (",policy_submodel_id", ",a.submodel_id") if explicit_owner else ("", "")
        )
        conn.run(
            f"""WITH added AS (
            INSERT INTO public.submodel_supplemental_semantic_id_reference(submodel_id,position,type)
               SELECT id,n-1,0 FROM ({owners}) owners(id,n) RETURNING id,submodel_id,position
          ) INSERT INTO public.submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value{column})
            SELECT a.id,0,11,CASE WHEN s.submodel_identifier=:model THEN 'scope-key-'||(a.position+1) ELSE 'outside-only' END{source}
              FROM added a JOIN public.submodel s ON s.id=a.submodel_id""",
            start=previous + 1,
            stop=size,
            model=MODEL,
        )
        conn.run("RESET enable_seqscan")
        conn.run("ANALYZE public.submodel_supplemental_semantic_id_reference")
        conn.run("ANALYZE public.submodel_supplemental_semantic_id_reference_key")
        count = conn.run(
            "SELECT count(*) FROM public.submodel_supplemental_semantic_id_reference_key"
        )[0][0]
        expected = size * 2 if extra else size
        if count != expected:
            raise RuntimeError(
                f"BENCH-SUPPLEMENTAL-ROWS expected {expected} supplemental keys, got {count}"
            )
        return count


def grow(
    cluster,
    axis,
    previous,
    count,
    target_value,
    properties_per_root,
    children,
    extra_target,
):
    with cluster.connect(axis) as conn:
        batch = 25000 if axis == "width" else max(1, 25000 // properties_per_root)
        inline_owner = has_inline_owner(conn, "public.property_element")
        owners = (",policy_submodel_id", ",submodel_id") if inline_owner else ("", "")
        for pos in range(previous + 1, count + 1, batch):
            end = min(pos + batch - 1, count)
            if axis == "width":
                extend_width(conn, pos, end, owners)
            else:
                extend_roots(conn, pos, end, properties_per_root, owners)
        if axis == "roots" and previous == 0 and extra_target:
            extend_width(
                conn,
                properties_per_root + 1,
                properties_per_root + extra_target,
                owners,
            )
        if previous == 0 and target_value != VALUE:
            conn.run(
                """
                UPDATE property_element p SET value_text = :value
                FROM submodel_element e JOIN submodel sm ON sm.id = e.submodel_id
                WHERE p.id = e.id AND e.idshort_path = :path AND sm.submodel_identifier = :model
            """,
                value=target_value,
                path=PROPERTY,
                model=MODEL,
            )
        if previous == 0 and children:
            # RI triggers reuse their initial plan as this single insert grows the table.
            conn.run("SET enable_seqscan=off")
            seed_collection(conn, children, target_value)
            conn.run("RESET enable_seqscan")
        conn.run("ANALYZE")
        actual = conn.run("""
            SELECT (SELECT count(*) FROM submodel), (SELECT count(*) FROM submodel_element),
                   (SELECT count(*) FROM property_element), (SELECT count(*) FROM submodel_payload)
        """)[0]
        roots = 1 if axis == "width" else count
        properties = (
            count if axis == "width" else count * properties_per_root + extra_target
        )
        expected = [
            roots,
            properties + children + bool(children),
            properties + children,
            roots,
        ]
        if list(actual) != expected:
            raise RuntimeError(f"BENCH-FIXTURE-COUNTS {actual} expected {expected}")
        return dict(
            zip(("submodels", "elements", "properties", "submodel_payloads"), actual)
        )


def service_environment(cluster, db):
    # Use an allowlist so external deployment variables cannot redirect the fixture.
    env = {
        key: os.environ[key]
        for key in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT")
        if key in os.environ
    }
    env.update(POSTGRES_DSN=cluster.dsn(db), SERVER_HOST="127.0.0.1", TZ="UTC")
    return env


def provision(cluster, db, args):
    with cluster.connect("postgres") as conn:
        if db not in ("width", "roots"):
            raise ValueError("BENCH-FIXTURE-DATABASE invalid axis")
        conn.run("CREATE DATABASE " + db)
    configure(cluster, db, args, service_environment(cluster, db), "configuration")


def configure(cluster, db, args, env, label):
    paths = args.source / "database"
    command = [
        args.bin_dir / "basyxconfigurationservice",
        "-databaseSchema",
        paths / "base.sql",
        "-customPatchPath",
        paths / "patches",
    ]
    path = args.output / f"{label}-{db}.log"
    with path.open("wb") as log:
        result = subprocess.run(
            command,
            check=False,
            cwd=args.source,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=180,
        )
    if result.returncode:
        raise RuntimeError(f"BENCH-FIXTURE-CONFIGURATION see {path}")


def provision_runtime(cluster, protected, writer, recorder, manager, follower):
    bindings = {"sm_protected": "binding-key"} if protected else {}
    if writer:
        bindings["sm_protected_writer"] = "writer-binding-key"
    if manager:
        bindings["sm_manager"] = "manager-key"
    if recorder:
        bindings["sm_recorder"] = "recorder-binding-key"
    with cluster.connect("postgres") as conn:
        cluster.create_login(conn, "sm_runtime")
        if follower:
            cluster.create_login(conn, "sm_policy_publisher")
        for login in bindings:
            cluster.create_login(conn, login)
    write_binding_keys(cluster, bindings)


def write_binding_keys(cluster, bindings):
    if bindings:
        keys = {login: secrets.token_hex(32) for login in bindings}
        files = {name: keys[login] for login, name in bindings.items()}
        files["binding-keys.json"] = json.dumps(keys)
        for name, contents in files.items():
            with open(
                cluster.work / name,
                "x",
                opener=lambda name, flags: os.open(name, flags, 0o600),
            ) as stream:
                stream.write(contents)


def migrate(cluster, db, args, issuer_url, *, additional_scopes=()):
    restricted = args.control_grants == "restricted"
    follower = args.controller_mode == "follower"
    publisher = "sm_policy_publisher" if follower else "sm_runtime"
    with cluster.connect(db) as conn:
        if restricted:
            conn.run(
                "GRANT SELECT ON basyxsystem,abac_policy_versions,abac_policy_rules,abac_policy_events TO "
                + ("sm_runtime, sm_policy_publisher" if follower else "sm_runtime")
            )
            conn.run(
                "GRANT USAGE ON SEQUENCE abac_policy_versions_version_id_seq,abac_policy_rules_rule_id_seq,abac_policy_events_event_id_seq TO "
                + publisher
            )
        else:
            conn.run("GRANT SELECT ON ALL TABLES IN SCHEMA public TO sm_runtime")
            conn.run("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO sm_runtime")
        conn.run(
            "GRANT INSERT, UPDATE, DELETE ON public.abac_policy_versions,public.abac_policy_rules,public.abac_policy_events TO "
            + publisher
        )
        if not restricted:
            conn.run("""
                GRANT INSERT, UPDATE, DELETE ON public.history_guard_config, public.async_job
                TO sm_runtime
            """)
    manifest = cluster.work / "migration.json"
    scope = {
        "name": "submodelrepositoryservice",
        "controllers" if restricted else "logins": ["sm_runtime"],
    }
    if follower:
        scope["controllers"].append(publisher)
        scope["startupPublisher"] = publisher
    if "sm_manager" in cluster.login_passwords:
        scope.update(
            managers=["sm_manager"], rebacAdministrators=[issuer_url + "|manager"]
        )
    env = service_environment(cluster, db)
    if args.engine == "protected":
        scope["protectedReaders"] = ["sm_protected"]
        if args.recording == "audit":
            scope["recorders"] = ["sm_recorder"]
        elif args.operation in ("patch", "create", "delete", "put"):
            scope["protectedWriters"] = ["sm_protected_writer"]
        env["RLS_PV_BINDING_KEYS_PATH"] = str(cluster.work / "binding-keys.json")
    manifest.write_text(json.dumps({"scopes": [scope, *additional_scopes]}))
    env.update(RLS_PV_ENABLED="true", RLS_PV_MIGRATION_PATH=str(manifest))
    start = time.perf_counter()
    configure(cluster, db, args, env, "migration")
    configuration_seconds = time.perf_counter() - start
    with cluster.connect(db) as conn:
        state = conn.run(
            "SELECT enforcement_state FROM public.basyxsystem ORDER BY identifier LIMIT 1"
        )
        if state != [["migrated"]]:
            raise RuntimeError(f"BENCH-FIXTURE-MIGRATION unexpected state {state}")
        if (
            follower
            and conn.run("""
            SELECT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relname LIKE 'abac_policy_%'
             AND CASE WHEN relkind='S' THEN has_sequence_privilege('sm_runtime',oid,'USAGE,UPDATE')
                    WHEN relkind='r' THEN has_any_column_privilege('sm_runtime',oid,'INSERT,UPDATE') OR has_table_privilege('sm_runtime',oid,'DELETE,TRUNCATE')
                    ELSE false END)
        """)[0][0]
        ):
            raise RuntimeError(
                "BENCH-FOLLOWER-WRITES follower can modify policy storage"
            )
        for login in (
            scope.get("protectedReaders", [])
            + scope.get("protectedWriters", [])
            + scope.get("recorders", [])
            + scope.get("controllers", [])
            + scope.get("managers", [])
        ):
            exposed = conn.run(
                """
                SELECT oid::regclass::text FROM pg_class
                WHERE relkind IN ('r','p','v','m') AND (oid IN ('public.submodel'::regclass, 'public.submodel_element'::regclass,
                              'public.property_element'::regclass, 'public.submodel_payload'::regclass,
                              'public.submodel_element_payload'::regclass, 'public.property_element_payload'::regclass)
                       OR (relnamespace='basyx_enforcement'::regnamespace AND relname IN ('property_value_lookup','language_value_lookup'))
                       OR (CAST(:restricted AS boolean) AND (relnamespace IN (SELECT schema_name::regnamespace FROM basyx_enforcement.relationship_scope)
                          OR oid IN ('public.aas'::regclass,'public.async_job'::regclass,'public.history_guard_config'::regclass))))
                  AND (has_any_column_privilege(CAST(:login AS name), oid, 'SELECT,INSERT,UPDATE')
                   OR has_table_privilege(CAST(:login AS name), oid, 'DELETE,TRUNCATE,TRIGGER'))
            """,
                login=login,
                restricted=restricted,
            )
            if exposed:
                raise RuntimeError(
                    f"BENCH-FIXTURE-PAYLOADPRIV {login} has direct privileges on {exposed}"
                )
        indexes = conn.run("""
            SELECT i.oid::regclass::text, pg_relation_size(i.oid), x.indisvalid AND x.indisready
            FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_class t ON t.oid=x.indrelid
            WHERE (i.relnamespace IN ('public'::regnamespace,'basyx_enforcement'::regnamespace) AND starts_with(i.relname,'ix_policy_'))
               OR (t.relnamespace='basyx_enforcement'::regnamespace AND t.relname IN ('property_value_lookup','language_value_lookup'))
            ORDER BY i.relname
        """)
        if any(not ready for _, _, ready in indexes):
            raise RuntimeError(
                "BENCH-FIXTURE-INDEX predicate index not ready after migration"
            )
        tables = conn.run("""
            SELECT oid::regclass::text,pg_table_size(oid) FROM pg_class
            WHERE relnamespace='basyx_enforcement'::regnamespace AND relname IN ('property_value_lookup','language_value_lookup')
        """)
        return {
            "configuration_seconds": configuration_seconds,
            "bindings": {
                kind: logins
                for kind, logins in scope.items()
                if kind not in ("name", "rebacAdministrators")
            },
            "value_index_bytes": {name: size for name, size, _ in indexes},
            "lookup_table_bytes": dict(tables),
        }
