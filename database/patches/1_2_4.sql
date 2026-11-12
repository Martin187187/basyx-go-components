-- ============================================================================
-- Project        : Eclipse BaSyx
-- Organization   : Fraunhofer IESE
-- File Type      : SQL Patch Script
-- Patch Version  : 1.2.4
-- Metamodel Ver. : 3.2
-- ----------------------------------------------------------------------------
-- Description:
--   Adds the opt-in RLS/protected-view read slice over existing Submodel data.
--   Legacy endpoints retain their existing authorization. This patch requires
--   CREATEROLE; service logins must inherit only the reader or broker role.
--
-- Copyright (c) Eclipse BaSyx Authors and Fraunhofer IESE
-- SPDX-License-Identifier: MIT
-- ============================================================================

DO $$
DECLARE
  role_name TEXT;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'basyx_rls_pv_policy', 'basyx_rls_pv_view',
    'basyx_rls_pv_reader', 'basyx_rls_pv_broker'
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
      EXECUTE format(
        'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
        role_name
      );
    ELSIF EXISTS (
      SELECT 1 FROM pg_roles WHERE rolname = role_name
        AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)
    ) THEN
      RAISE EXCEPTION 'RLS-PV-MIGRATE-UNSAFER an existing prototype role is privileged';
    END IF;
  END LOOP;
END;
$$;

CREATE SCHEMA basyx_rls AUTHORIZATION basyx_rls_pv_policy;
CREATE SCHEMA aas_read AUTHORIZATION basyx_rls_pv_view;
REVOKE ALL ON SCHEMA basyx_rls, aas_read FROM PUBLIC;

CREATE TABLE basyx_rls.principal (
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  clearance SMALLINT NOT NULL CHECK (clearance BETWEEN 0 AND 2),
  is_maintainer BOOLEAN NOT NULL DEFAULT FALSE,
  plants TEXT[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (issuer, subject),
  CHECK (issuer <> '' AND subject <> '' AND tenant_id <> '')
);

CREATE TABLE basyx_rls.resource (
  auth_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  submodel_id BIGINT NOT NULL REFERENCES public.submodel(id) ON DELETE CASCADE,
  sme_id BIGINT UNIQUE REFERENCES public.submodel_element(id) ON DELETE CASCADE,
  parent_auth_id UUID REFERENCES basyx_rls.resource(auth_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
  plant TEXT NOT NULL CHECK (plant <> ''),
  classification SMALLINT NOT NULL CHECK (classification BETWEEN 0 AND 2),
  value_classification SMALLINT NOT NULL CHECK (value_classification BETWEEN 0 AND 2),
  CHECK ((sme_id IS NULL) = (parent_auth_id IS NULL)),
  CHECK (parent_auth_id IS DISTINCT FROM auth_id)
);
CREATE UNIQUE INDEX rls_pv_one_submodel_root
  ON basyx_rls.resource (submodel_id) WHERE sme_id IS NULL;
CREATE INDEX rls_pv_resource_parent ON basyx_rls.resource (parent_auth_id);

CREATE TABLE basyx_rls.viewer_grant (
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  resource_id UUID NOT NULL REFERENCES basyx_rls.resource(auth_id) ON DELETE CASCADE,
  PRIMARY KEY (issuer, subject, resource_id)
);

CREATE TABLE basyx_rls.request_context (
  backend_pid INTEGER NOT NULL,
  transaction_id XID8 NOT NULL,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (backend_pid, transaction_id)
);
CREATE INDEX rls_pv_request_expiry ON basyx_rls.request_context (expires_at);

ALTER TABLE basyx_rls.principal OWNER TO basyx_rls_pv_policy;
ALTER TABLE basyx_rls.resource OWNER TO basyx_rls_pv_policy;
ALTER TABLE basyx_rls.viewer_grant OWNER TO basyx_rls_pv_policy;
ALTER TABLE basyx_rls.request_context OWNER TO basyx_rls_pv_policy;

CREATE FUNCTION basyx_rls.bind_request(
  p_pid INTEGER, p_xid TEXT, p_issuer TEXT, p_subject TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  inserted INTEGER;
BEGIN
  IF p_pid <= 0 OR p_issuer = '' OR p_subject = '' THEN
    RETURN FALSE;
  END IF;
  DELETE FROM basyx_rls.request_context WHERE expires_at <= clock_timestamp();
  INSERT INTO basyx_rls.request_context
    (backend_pid, transaction_id, issuer, subject, expires_at)
  VALUES (p_pid, p_xid::xid8, p_issuer, p_subject, clock_timestamp() + INTERVAL '15 seconds')
  ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS inserted = ROW_COUNT;
  RETURN inserted = 1;
END;
$$;

CREATE FUNCTION basyx_rls.unbind_request(p_pid INTEGER, p_xid TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  DELETE FROM basyx_rls.request_context
  WHERE backend_pid = p_pid AND transaction_id = p_xid::xid8;
  RETURN FOUND;
END;
$$;

CREATE FUNCTION basyx_rls.current_principal()
RETURNS SETOF basyx_rls.principal
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT p.*
  FROM basyx_rls.request_context AS c
  JOIN basyx_rls.principal AS p
    ON p.issuer = c.issuer AND p.subject = c.subject
  WHERE c.backend_pid = pg_backend_pid()
    AND c.transaction_id = pg_current_xact_id_if_assigned()
    AND c.expires_at > statement_timestamp()
$$;

CREATE FUNCTION basyx_rls.can_read(p_resource UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  WITH RECURSIVE lineage AS (
    SELECT r.*, 1 AS level
    FROM basyx_rls.resource AS r WHERE r.auth_id = p_resource
    UNION ALL
    SELECT parent.*, child.level + 1
    FROM basyx_rls.resource AS parent
    JOIN lineage AS child ON parent.auth_id = child.parent_auth_id
    WHERE child.level < 32
  )
  SELECT EXISTS (
    SELECT 1 FROM basyx_rls.current_principal() AS p
    WHERE EXISTS (
      SELECT 1 FROM lineage WHERE parent_auth_id IS NULL AND sme_id IS NULL
    )
    AND NOT EXISTS (
      SELECT 1
      FROM lineage AS r
      LEFT JOIN public.submodel_element AS e ON e.id = r.sme_id
      LEFT JOIN basyx_rls.resource AS parent ON parent.auth_id = r.parent_auth_id
      WHERE r.tenant_id <> p.tenant_id OR r.classification > p.clearance
        OR (r.sme_id IS NOT NULL AND (
          e.id IS NULL OR e.model_type NOT IN (10, 11)
          OR e.submodel_id <> r.submodel_id
          OR parent.submodel_id <> r.submodel_id
          OR e.parent_sme_id IS DISTINCT FROM parent.sme_id
        ))
    )
    AND (
      (p.is_maintainer AND NOT EXISTS (
        SELECT 1 FROM lineage WHERE NOT (plant = ANY(p.plants))
      ))
      OR EXISTS (
        SELECT 1 FROM basyx_rls.viewer_grant AS g
        JOIN lineage AS root ON root.auth_id = g.resource_id AND root.sme_id IS NULL
        WHERE g.issuer = p.issuer AND g.subject = p.subject
      )
    )
  )
$$;

CREATE FUNCTION basyx_rls.can_read_value(p_resource UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT basyx_rls.can_read(p_resource) AND EXISTS (
    SELECT 1 FROM basyx_rls.resource AS r, basyx_rls.current_principal() AS p
    WHERE r.auth_id = p_resource AND r.value_classification <= p.clearance
  )
$$;

CREATE FUNCTION basyx_rls.runtime_safe(p_purpose TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT p_purpose IN ('reader', 'broker')
    AND pg_has_role(session_user,
      CASE p_purpose WHEN 'reader' THEN 'basyx_rls_pv_reader' ELSE 'basyx_rls_pv_broker' END,
      'USAGE')
    AND NOT pg_has_role(session_user, 'basyx_rls_pv_policy', 'MEMBER')
    AND NOT pg_has_role(session_user, 'basyx_rls_pv_view', 'MEMBER')
    AND NOT pg_has_role(session_user,
      CASE p_purpose WHEN 'reader' THEN 'basyx_rls_pv_broker' ELSE 'basyx_rls_pv_reader' END,
      'MEMBER')
    AND NOT EXISTS (
      SELECT 1 FROM pg_roles AS r
      WHERE pg_has_role(session_user, r.oid, 'MEMBER')
        AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb)
    )
    AND NOT EXISTS (
      SELECT 1 FROM pg_class AS c JOIN pg_namespace AS n ON n.oid = c.relnamespace
      WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
        AND n.nspname IN ('public', 'basyx_rls')
        AND (has_table_privilege(session_user, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
          OR has_any_column_privilege(session_user, c.oid, 'SELECT,INSERT,UPDATE'))
    )
$$;

ALTER FUNCTION basyx_rls.bind_request(INTEGER, TEXT, TEXT, TEXT) OWNER TO basyx_rls_pv_policy;
ALTER FUNCTION basyx_rls.unbind_request(INTEGER, TEXT) OWNER TO basyx_rls_pv_policy;
ALTER FUNCTION basyx_rls.current_principal() OWNER TO basyx_rls_pv_policy;
ALTER FUNCTION basyx_rls.can_read(UUID) OWNER TO basyx_rls_pv_policy;
ALTER FUNCTION basyx_rls.can_read_value(UUID) OWNER TO basyx_rls_pv_policy;
ALTER FUNCTION basyx_rls.runtime_safe(TEXT) OWNER TO basyx_rls_pv_policy;

-- The trusted policy owner reads metadata while evaluating the policy.
-- The view owner and API reader are neither this owner nor members of it.
ALTER TABLE basyx_rls.resource ENABLE ROW LEVEL SECURITY;
CREATE POLICY rls_pv_read ON basyx_rls.resource
  FOR SELECT TO basyx_rls_pv_view
  USING (basyx_rls.can_read(auth_id));

GRANT USAGE ON SCHEMA public TO basyx_rls_pv_view, basyx_rls_pv_policy;
GRANT SELECT (id, submodel_identifier, id_short) ON public.submodel TO basyx_rls_pv_view;
GRANT SELECT (id, submodel_id, parent_sme_id, position, id_short, model_type, idshort_path)
  ON public.submodel_element TO basyx_rls_pv_view;
GRANT SELECT ON public.property_element TO basyx_rls_pv_view;
GRANT SELECT (id, submodel_id, parent_sme_id, model_type)
  ON public.submodel_element TO basyx_rls_pv_policy;
GRANT SELECT ON basyx_rls.resource TO basyx_rls_pv_view;

CREATE VIEW aas_read.submodels WITH (security_barrier = true) AS
SELECT r.auth_id, s.submodel_identifier AS id, s.id_short
FROM basyx_rls.resource AS r
JOIN public.submodel AS s ON s.id = r.submodel_id
WHERE r.sme_id IS NULL;

CREATE VIEW aas_read.elements WITH (security_barrier = true) AS
SELECT r.auth_id, root.auth_id AS submodel_auth_id,
  s.submodel_identifier AS submodel_id, r.parent_auth_id,
  e.id_short, e.idshort_path, e.position, e.model_type, p.value_type,
  CASE WHEN basyx_rls.can_read_value(r.auth_id) THEN
    COALESCE(p.value_text, p.value_num::text, p.value_bool::text, p.value_time::text,
      p.value_date::text, p.value_datetime::text)
  END AS value,
  CASE WHEN basyx_rls.can_read_value(r.auth_id) THEN p.value_num END AS value_num
FROM basyx_rls.resource AS r
JOIN public.submodel_element AS e ON e.id = r.sme_id
JOIN public.submodel AS s ON s.id = e.submodel_id
JOIN basyx_rls.resource AS root ON root.submodel_id = s.id AND root.sme_id IS NULL
LEFT JOIN public.property_element AS p ON p.id = e.id
WHERE e.model_type IN (10, 11);

ALTER VIEW aas_read.submodels OWNER TO basyx_rls_pv_view;
ALTER VIEW aas_read.elements OWNER TO basyx_rls_pv_view;

REVOKE ALL ON ALL TABLES IN SCHEMA basyx_rls FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA basyx_rls FROM PUBLIC;
GRANT USAGE ON SCHEMA basyx_rls TO basyx_rls_pv_view, basyx_rls_pv_reader, basyx_rls_pv_broker;
GRANT USAGE ON SCHEMA aas_read TO basyx_rls_pv_reader;
GRANT SELECT ON aas_read.submodels, aas_read.elements TO basyx_rls_pv_reader;
GRANT EXECUTE ON FUNCTION basyx_rls.can_read(UUID), basyx_rls.can_read_value(UUID)
  TO basyx_rls_pv_view, basyx_rls_pv_reader;
GRANT EXECUTE ON FUNCTION basyx_rls.runtime_safe(TEXT)
  TO basyx_rls_pv_reader, basyx_rls_pv_broker;
GRANT EXECUTE ON FUNCTION basyx_rls.bind_request(INTEGER, TEXT, TEXT, TEXT),
  basyx_rls.unbind_request(INTEGER, TEXT) TO basyx_rls_pv_broker;

UPDATE basyxsystem
SET schema_version = 'v1.2.4', state = 'clean'
WHERE identifier = (SELECT identifier FROM basyxsystem ORDER BY identifier ASC LIMIT 1);
