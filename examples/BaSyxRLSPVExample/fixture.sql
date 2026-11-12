-- ============================================================================
-- Project        : Eclipse BaSyx
-- Organization   : Fraunhofer IESE
-- File Type      : SQL Demo Fixture
-- Description    : Local-only users, grants and real Submodel storage rows.
-- Copyright (c) Eclipse BaSyx Authors and Fraunhofer IESE
-- SPDX-License-Identifier: MIT
-- ============================================================================

CREATE ROLE rls_demo_reader LOGIN PASSWORD 'reader-demo-only';
CREATE ROLE rls_demo_broker LOGIN PASSWORD 'broker-demo-only';
GRANT basyx_rls_pv_reader TO rls_demo_reader;
GRANT basyx_rls_pv_broker TO rls_demo_broker;

INSERT INTO basyx_rls.principal
  (issuer, subject, tenant_id, clearance, is_maintainer, plants)
VALUES
  ('http://localhost:18080/realms/rls-pv', 'alice', 'Acme', 1, TRUE, ARRAY['Berlin']),
  ('http://localhost:18080/realms/rls-pv', 'bob', 'Acme', 0, FALSE, '{}'),
  ('http://localhost:18080/realms/rls-pv', 'mallory', 'Other', 2, TRUE, ARRAY['Berlin']),
  ('http://localhost:18080/realms/rls-pv', 'carol', 'Acme', 2, TRUE, ARRAY['Berlin']);

DO $$
DECLARE
  sm_id BIGINT;
  operating_id BIGINT;
  private_id BIGINT;
  element_id BIGINT;
  item RECORD;
BEGIN
  INSERT INTO public.submodel (submodel_identifier, id_short)
  VALUES ('urn:example:rls:technical-data', 'TechnicalData') RETURNING id INTO sm_id;
  INSERT INTO public.submodel_payload (submodel_id, extensions_payload)
  VALUES (sm_id, '[{"name":"unfiltered-secret","value":"payloadMustNeverLeak"}]');
  INSERT INTO basyx_rls.resource
    (auth_id, submodel_id, tenant_id, plant, classification, value_classification)
  VALUES ('10000000-0000-0000-0000-000000000001', sm_id, 'Acme', 'Berlin', 0, 0);

  INSERT INTO public.submodel_element
    (submodel_id, id_short, model_type, idshort_path)
  VALUES (sm_id, 'OperatingData', 10, 'OperatingData') RETURNING id INTO operating_id;
  INSERT INTO basyx_rls.resource
    (auth_id, submodel_id, sme_id, parent_auth_id, tenant_id, plant, classification, value_classification)
  VALUES ('10000000-0000-0000-0000-000000000010', sm_id, operating_id,
    '10000000-0000-0000-0000-000000000001', 'Acme', 'Berlin', 0, 0);

  INSERT INTO public.submodel_element
    (submodel_id, parent_sme_id, id_short, model_type, idshort_path)
  VALUES (sm_id, operating_id, 'PrivateCollection', 10, 'OperatingData.PrivateCollection')
  RETURNING id INTO private_id;
  INSERT INTO basyx_rls.resource
    (auth_id, submodel_id, sme_id, parent_auth_id, tenant_id, plant, classification, value_classification)
  VALUES ('10000000-0000-0000-0000-000000000020', sm_id, private_id,
    '10000000-0000-0000-0000-000000000010', 'Acme', 'Berlin', 1, 1);

  FOR item IN SELECT * FROM (VALUES
    ('Temperature', 75::numeric, NULL::text, 7, 0, 0, operating_id,
      '10000000-0000-0000-0000-000000000011'::uuid),
    ('ServiceNote', NULL::numeric, 'Bearing needs inspection', 24, 1, 1, operating_id,
      '10000000-0000-0000-0000-000000000012'::uuid),
    ('PurchasePrice', 12000::numeric, NULL::text, 7, 2, 2, operating_id,
      '10000000-0000-0000-0000-000000000013'::uuid),
    ('MaskedReading', 888::numeric, NULL::text, 7, 0, 1, operating_id,
      '10000000-0000-0000-0000-000000000014'::uuid),
    ('RestrictedChild', 123::numeric, NULL::text, 7, 0, 0, private_id,
      '10000000-0000-0000-0000-000000000021'::uuid)
  ) AS x(name, number_value, text_value, value_type, classification, value_classification, parent_id, auth_id)
  LOOP
    INSERT INTO public.submodel_element
      (submodel_id, parent_sme_id, id_short, model_type, idshort_path)
    VALUES (sm_id, item.parent_id, item.name, 11,
      CASE WHEN item.parent_id = private_id THEN 'OperatingData.PrivateCollection.' ELSE 'OperatingData.' END || item.name)
    RETURNING id INTO element_id;
    INSERT INTO public.property_element (id, value_type, value_num, value_text)
    VALUES (element_id, item.value_type, item.number_value, item.text_value);
    INSERT INTO basyx_rls.resource
      (auth_id, submodel_id, sme_id, parent_auth_id, tenant_id, plant, classification, value_classification)
    VALUES (item.auth_id, sm_id, element_id,
      CASE WHEN item.parent_id = private_id
        THEN '10000000-0000-0000-0000-000000000020'::uuid
        ELSE '10000000-0000-0000-0000-000000000010'::uuid END,
      'Acme', 'Berlin', item.classification, item.value_classification);
  END LOOP;

  INSERT INTO public.submodel_element
    (submodel_id, parent_sme_id, id_short, model_type, idshort_path)
  VALUES (sm_id, operating_id, 'UnregisteredSecret', 11, 'OperatingData.UnregisteredSecret');
END;
$$;

INSERT INTO basyx_rls.viewer_grant (issuer, subject, resource_id)
VALUES
  ('http://localhost:18080/realms/rls-pv', 'bob', '10000000-0000-0000-0000-000000000001'),
  ('http://localhost:18080/realms/rls-pv', 'mallory', '10000000-0000-0000-0000-000000000001');
