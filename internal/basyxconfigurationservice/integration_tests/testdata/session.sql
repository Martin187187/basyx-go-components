/*******************************************************************************
* Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
*
* Permission is hereby granted, free of charge, to any person obtaining
* a copy of this software and associated documentation files (the
* "Software"), to deal in the Software without restriction, including
* without limitation the rights to use, copy, modify, merge, publish,
* distribute, sublicense, and/or sell copies of the Software, and to
* permit persons to whom the Software is furnished to do so, subject to
* the following conditions:
*
* The above copyright notice and this permission notice shall be
* included in all copies or substantial portions of the Software.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
* EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
* NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
* LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
* OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
* WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*
* SPDX-License-Identifier: MIT
******************************************************************************/

-- create_database
CREATE DATABASE TEST_DATABASE TEMPLATE template0;

-- create_database_from_schema_template
CREATE DATABASE TEST_DATABASE TEMPLATE TEST_TEMPLATE;

-- create_owned_database
CREATE DATABASE TEST_DATABASE OWNER TEST_MIGRATOR TEMPLATE template0;

-- drop_database
DROP DATABASE TEST_DATABASE WITH (FORCE);

-- create_logins
CREATE ROLE TEST_MIGRATOR LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'scope-integration';
CREATE ROLE TEST_ALPHA LOGIN PASSWORD 'scope-integration';
CREATE ROLE TEST_BETA LOGIN PASSWORD 'scope-integration';
CREATE ROLE TEST_READER LOGIN PASSWORD 'scope-integration';
CREATE ROLE TEST_OLD LOGIN PASSWORD 'scope-integration';
CREATE ROLE TEST_PROTECTED LOGIN PASSWORD 'scope-integration';

-- drop_logins
DROP ROLE TEST_ALPHA, TEST_BETA, TEST_READER, TEST_OLD, TEST_PROTECTED, TEST_MIGRATOR;

-- seed
GRANT SELECT ON ALL TABLES IN SCHEMA public TO TEST_ALPHA, TEST_BETA, TEST_READER, TEST_OLD;
GRANT INSERT, UPDATE, DELETE ON abac_policy_versions,abac_policy_rules,abac_policy_events TO TEST_ALPHA, TEST_BETA;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO TEST_ALPHA, TEST_BETA;
INSERT INTO abac_policy_versions(service_scope,policy_id,status,source_type,configured_policy_json,configured_policy_hash,
materialized_policy_json,materialized_policy_hash) SELECT s,'test','active','test','{}','c','{}','m'
    FROM (VALUES ('alpha'),('beta')) AS scopes(s);
INSERT INTO aas (aas_id,auth_uuid) VALUES ('urn:scope:test:aas','00000000-0000-4000-8000-000000000001');
INSERT INTO rebac_object_revision (object_key,revision) VALUES ('repository:aas',9);
INSERT INTO rebac_submodel_link (submodel_uuid,aas_uuid,approved_by)
  VALUES ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000001','legacy');
INSERT INTO rebac_derivation (object_type,object_uuid,source_type,source_uuid)
  VALUES ('aas_descriptor','00000000-0000-4000-8000-000000000003','aas','00000000-0000-4000-8000-000000000001');
INSERT INTO rebac_invitation (id,token_hash,object_key,object_type,object_uuid,relation,expires_at,max_uses,used_count,created_by)
  VALUES ('00000000-0000-4000-8000-000000000004',sha256('test'::bytea),'aas:00000000-0000-4000-8000-000000000001',
          'aas','00000000-0000-4000-8000-000000000001','viewer',now()+interval '3 hours',4,2,'legacy');

-- grant_unsafe_membership
GRANT TEST_BETA TO TEST_ALPHA;

-- revoke_unsafe_membership
REVOKE TEST_BETA FROM TEST_ALPHA;

-- disable_old_login
ALTER ROLE TEST_OLD NOLOGIN;

-- property_fixture
CREATE TABLE public.test_property_decision (
  id BIGINT PRIMARY KEY, allowed BOOLEAN NOT NULL, idshort BOOLEAN NOT NULL, semantic BOOLEAN NOT NULL, value BOOLEAN NOT NULL
);
CREATE OR REPLACE FUNCTION basyx_enforcement.property_decision(p_sm_id BIGINT,p_sme_id BIGINT,request JSONB)
RETURNS TABLE(row_visible BOOLEAN,idshort_visible BOOLEAN,semantic_visible BOOLEAN,value_visible BOOLEAN)
LANGUAGE SQL STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT test.allowed,test.idshort,test.semantic,test.value FROM public.test_property_decision test
  JOIN public.submodel_element e ON e.id=test.id WHERE e.submodel_id=p_sm_id AND e.id=p_sme_id
$$;
REVOKE ALL ON FUNCTION basyx_enforcement.property_decision(BIGINT,BIGINT,JSONB) FROM PUBLIC;

-- property_data
INSERT INTO public.submodel(submodel_identifier,id_short) VALUES ('urn:scope:property','Properties');
INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
  SELECT id,n,n,CASE WHEN n='List' THEN 9 ELSE 11 END FROM public.submodel,
  (VALUES ('Pressure'),('Hidden'),('WithKeys'),('List')) roots(n) WHERE submodel_identifier='urn:scope:property';
INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,position,model_type)
  SELECT submodel_id,id,'IndexLabel','List[0]',0,11 FROM public.submodel_element WHERE idshort_path='List';
INSERT INTO public.property_element(id,value_type,value_num)
  SELECT id,7,12.340 FROM public.submodel_element WHERE model_type=11;
INSERT INTO public.submodel_element_payload(submodel_element_id,description_payload,displayname_payload,qualifiers_payload)
  SELECT id,'[{"language":"en","text":"Pressure range"}]','[{"language":"en","text":"Pressure"}]',
    '[{"type":"origin","valueType":"xs:string","value":"sensor"}]'
  FROM public.submodel_element WHERE idshort_path='Pressure';
INSERT INTO public.submodel_element_semantic_id_reference(id,type)
 SELECT id,0 FROM public.submodel_element WHERE model_type=11;
INSERT INTO public.submodel_element_semantic_id_reference_key(reference_id,position,type,value)
 SELECT id,0,0,'urn:scope:test:semantics' FROM public.submodel_element WHERE model_type=11;
INSERT INTO public.submodel_element_semantic_id_reference_payload(reference_id,parent_reference_payload)
 SELECT id,'{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:scope:pressure"}]}'
 FROM public.submodel_element WHERE idshort_path='Pressure';

-- projected_masks
INSERT INTO public.test_property_decision
 SELECT id,idshort_path<>'Hidden',idshort_path<>'List[0]',idshort_path<>'List[0]',idshort_path<>'List[0]'
   FROM public.submodel_element WHERE model_type=11;

-- scalar_representation_types
WITH children AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
    SELECT s.id,k.label,k.label,11 FROM public.submodel s
    CROSS JOIN (VALUES('SmallInt'),('Short'),('Bool'),('OverflowByte'),('Exponent')) k(label)
    WHERE s.submodel_identifier='urn:scope:property' RETURNING id,id_short
) INSERT INTO public.property_element(id,value_type,value_text)
  SELECT c.id,k.kind,k.lexical FROM children c JOIN (VALUES
    ('SmallInt',16,'42'),('Short',23,'42'),('Bool',2,'1'),('OverflowByte',3,'256'),('Exponent',7,'1e+7')
  ) k(label,kind,lexical) ON c.id_short=k.label;

-- grant_unlisted_read_capability
CREATE FUNCTION basyx_enforcement.protected_reader_safe(text, integer)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS 'SELECT true';
REVOKE ALL ON FUNCTION basyx_enforcement.protected_reader_safe(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION basyx_enforcement.protected_reader_safe(text, integer) TO TEST_PROTECTED;

-- revoke_unlisted_read_capability
REVOKE EXECUTE ON FUNCTION basyx_enforcement.protected_reader_safe(text, integer) FROM TEST_PROTECTED;

-- grant_raw_column
GRANT SELECT(value_num) ON public.property_element TO TEST_PROTECTED;

-- revoke_raw_column
REVOKE SELECT(value_num) ON public.property_element FROM TEST_PROTECTED;

-- archive_verifier
GRANT USAGE ON SCHEMA basyx_rebac_archive TO TEST_OLD;
GRANT SELECT ON basyx_rebac_archive.rebac_audit_event TO TEST_OLD;

-- protected_policy
UPDATE public.abac_policy_versions SET status='staged' WHERE service_scope='alpha';
INSERT INTO public.abac_policy_rules
  (version_id,policy_id,service_scope,rule_index,matched_rule_id,configured_rule_json,materialized_rule_json,attributes_json,objects_json,
   formula_json,filters_json,access,rights,rule_hash,materialized_rule_hash)
SELECT version_id,policy_id,service_scope,1,'test-scoped-property','{}','{}','[{"CLAIM":"sub"}]','[{"ROUTE":"/submodels/*"}]',
  '{"$eq":[{"$attribute":{"CLAIM":"sub"}},{"$strVal":"allowed"}]}',
  '[{"FRAGMENT":"$sme.Pressure#value","CONDITION":{"$boolean":false}}]','ALLOW',ARRAY['READ'],'r','m'
FROM public.abac_policy_versions WHERE service_scope='alpha';
UPDATE public.abac_policy_versions SET status='active' WHERE service_scope='alpha';

-- grant_signing_column
GRANT SELECT(secret) ON basyx_enforcement.request_key TO TEST_BETA;

-- revoke_signing_column
REVOKE SELECT(secret) ON basyx_enforcement.request_key FROM TEST_BETA;

-- collection_data
INSERT INTO public.submodel(submodel_identifier,id_short) VALUES ('urn:test:protected:collection','Collections');
INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
  SELECT id,'C','C',10 FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection';
INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position)
  SELECT e.submodel_id,e.id,v.label,'C.'||v.label,v.kind,v.position FROM public.submodel_element e
  CROSS JOIN (VALUES('Group',10,2),('End',11,3),('First',11,1),('Empty',10,4)) v(label,kind,position) WHERE e.idshort_path='C';
INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position)
  SELECT e.submodel_id,e.id,v.label,'C.Group.'||v.label,11,v.position FROM public.submodel_element e
  CROSS JOIN (VALUES('B',2),('A',1)) v(label,position) WHERE e.idshort_path='C.Group';
INSERT INTO public.property_element(id,value_type,value_text)
  SELECT id,26,'data-'||idshort_path FROM public.submodel_element WHERE model_type=11;
INSERT INTO public.submodel_element_payload(submodel_element_id,description_payload)
  SELECT id,'[{"language":"en","text":"Collection description"}]' FROM public.submodel_element WHERE idshort_path='C.Group';
INSERT INTO public.submodel_element_semantic_id_reference(id,type)
 SELECT id,0 FROM public.submodel_element WHERE idshort_path='C.Group';
INSERT INTO public.submodel_element_semantic_id_reference_key(reference_id,position,type,value)
 SELECT id,0,0,'urn:scope:test:collection' FROM public.submodel_element WHERE idshort_path='C.Group';

-- nested_path_list
WITH list AS (
    INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position)
        SELECT submodel_id,id,'Steps','C.Group.Steps',9,3 FROM public.submodel_element WHERE idshort_path='C.Group'
        RETURNING id,submodel_id,idshort_path
), members AS (
    INSERT INTO public.submodel_element(submodel_id,parent_sme_id,idshort_path,model_type,position)
        SELECT l.submodel_id,l.id,l.idshort_path||'['||n||']',11,n FROM list l CROSS JOIN generate_series(0,1) n
        RETURNING id
) INSERT INTO public.property_element(id,value_type,value_text) SELECT id,24,'step' FROM members;

-- unsupported_collection_child
INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position)
  SELECT submodel_id,id,'Unsupported','C.Group.Unsupported',12,3 FROM public.submodel_element WHERE idshort_path='C.Group';

-- unsupported_collection_operation
INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,model_type,position)
  SELECT submodel_id,id,'UnsupportedOperation','C.Group.UnsupportedOperation',21,4 FROM public.submodel_element WHERE idshort_path='C.Group';

-- representation_metadata
UPDATE public.submodel_element SET category='Representation metadata' WHERE idshort_path='C.Group.B';
INSERT INTO public.submodel_element_payload(submodel_element_id,description_payload)
  SELECT id,'[{"language":"en","text":"Property description"}]' FROM public.submodel_element WHERE idshort_path='C.Group.B';
INSERT INTO public.property_element_payload(property_element_id,value_id_payload)
  SELECT id,'[{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:test:representation:value-id"}]},{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:fixture:unused-tail"}]}]'
    FROM public.submodel_element WHERE idshort_path='C.Group.B';
INSERT INTO public.submodel_element_semantic_id_reference(id,type)
  SELECT id,0 FROM public.submodel_element WHERE idshort_path='C.Group.B';
INSERT INTO public.submodel_element_semantic_id_reference_key(reference_id,position,type,value)
  SELECT id,0,0,'urn:test:representation:semantic' FROM public.submodel_element WHERE idshort_path='C.Group.B';

-- public_company_storage
GRANT INSERT, UPDATE, DELETE ON public.descriptor, public.descriptor_payload, public.company_descriptor,
    public.company_descriptor_name_option, public.company_descriptor_asset_id_regex,
    public.aas_descriptor_endpoint, public.resource_revision TO TEST_ALPHA;
GRANT UPDATE (administration_created_at, administration_updated_at) ON public.aas_descriptor, public.submodel_descriptor TO TEST_ALPHA;

-- identifier_data
WITH seeded AS (
 INSERT INTO public.submodel(submodel_identifier,id_short) VALUES ('model:A','Visible'),('model:B','Hidden'),
 ('model:C',NULL),('model:D','Visible'),('model:E','Visible') RETURNING id
) INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM seeded;

-- scalar_equality_data
INSERT INTO public.submodel(submodel_identifier,id_short) VALUES ('urn:scalar:a','A'),('urn:scalar:b','B');
INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
    SELECT s.id,n,n,CASE n WHEN 'Language' THEN 8 ELSE 11 END FROM public.submodel s
    CROSS JOIN (VALUES ('String'),('Number'),('Bool'),('Time'),('Date'),('DateTime'),('Language'),('Empty')) names(n)
    WHERE s.submodel_identifier='urn:scalar:a';
INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
    SELECT id,'Other','Other',11 FROM public.submodel WHERE submodel_identifier='urn:scalar:b';
INSERT INTO public.property_element(id,value_type,value_text,value_num,value_bool)
    SELECT e.id,CASE e.id_short WHEN 'Time' THEN 25 WHEN 'Date' THEN 4 WHEN 'DateTime' THEN 5 ELSE 24 END,
        CASE e.id_short WHEN 'String' THEN 'alpha' WHEN 'Other' THEN 'other-model-only'
            WHEN 'Time' THEN '08:09:10.25' WHEN 'Date' THEN '2024-06-13' WHEN 'DateTime' THEN '2024-06-13T08:09:10Z' END,
        CASE WHEN e.id_short='Number' THEN 12.340 END,CASE WHEN e.id_short='Bool' THEN false END
    FROM public.submodel s JOIN public.submodel_element e ON s.id=e.submodel_id
    WHERE s.submodel_identifier IN ('urn:scalar:a','urn:scalar:b') AND e.id_short<>'Language';
INSERT INTO public.multilanguage_property_value(submodel_element_id,language,text)
    SELECT e.id,'en','translated' FROM public.submodel_element e WHERE e.id_short='Language';
WITH ref AS (
    INSERT INTO public.submodel_element_semantic_id_reference(id,type)
    SELECT e.id,0 FROM public.submodel_element e WHERE e.id_short='String' RETURNING id
) INSERT INTO public.submodel_element_semantic_id_reference_key(reference_id,position,type,value)
  SELECT id,0,1,'urn:semantic:original' FROM ref;

-- change_scalar_ownership
UPDATE public.submodel_element SET submodel_id=(SELECT id FROM public.submodel WHERE submodel_identifier='urn:scalar:b')
 WHERE id_short IN ('String','Language');
UPDATE public.multilanguage_property_value SET text='changed' WHERE text='translated';
UPDATE public.property_element SET value_text='moved' WHERE value_text='alpha';
DELETE FROM public.property_element WHERE value_text='other-model-only';

-- populated_release
WITH sm AS (
    INSERT INTO public.submodel(submodel_identifier,id_short) VALUES ('urn:upgrade:wide','Upgrade') RETURNING id
), elements AS (
    INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
    SELECT sm.id,'P'||i,'P'||i,11 FROM sm CROSS JOIN generate_series(1,120001) i RETURNING id,id_short
)
INSERT INTO public.property_element(id,value_type,value_text)
SELECT id,24,'legacy-'||id_short FROM elements;

-- limited_control
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM TEST_ALPHA;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM TEST_ALPHA;
GRANT SELECT ON basyxsystem,abac_policy_versions,abac_policy_rules,abac_policy_events,history_guard_config,async_job TO TEST_ALPHA;
GRANT INSERT,UPDATE,DELETE ON abac_policy_versions,abac_policy_rules,abac_policy_events,history_guard_config,async_job TO TEST_ALPHA;
GRANT USAGE ON SEQUENCE abac_policy_versions_version_id_seq,abac_policy_rules_rule_id_seq,abac_policy_events_event_id_seq TO TEST_ALPHA;


-- prepare_evidence_inspector
REVOKE SELECT ON ALL TABLES IN SCHEMA public FROM TEST_READER,TEST_OLD;

-- strict_control
REVOKE ALL ON public.async_job,public.history_guard_config FROM TEST_ALPHA;

-- isolated_admin_publisher
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM TEST_OLD;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM TEST_OLD;

-- restrict_policy_follower
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM TEST_READER;
GRANT SELECT ON basyxsystem,abac_policy_versions,abac_policy_rules,abac_policy_events TO TEST_READER;

-- grant_follower_policy_write
GRANT UPDATE(operation) ON public.abac_policy_events TO TEST_READER;

-- revoke_follower_policy_write
REVOKE UPDATE(operation) ON public.abac_policy_events FROM TEST_READER;

-- restrict_policy_management_controller
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM TEST_BETA;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM TEST_BETA;
GRANT SELECT ON basyxsystem TO TEST_BETA;
GRANT SELECT,INSERT,UPDATE,DELETE ON abac_policy_versions,abac_policy_rules,abac_policy_events TO TEST_BETA;
GRANT USAGE ON SEQUENCE abac_policy_versions_version_id_seq,abac_policy_rules_rule_id_seq,abac_policy_events_event_id_seq TO TEST_BETA;

-- root_semantic_keys
INSERT INTO public.submodel_payload(submodel_id)
SELECT id FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection';
INSERT INTO public.submodel_semantic_id_reference(id,type)
SELECT id,0 FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection';
INSERT INTO public.submodel_semantic_id_reference_key(reference_id,position,type,value)
SELECT id,0,0,'urn:test:root-semantic' FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection';

-- supplemental_semantic_keys
WITH other AS (
    INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:test:supplemental:other','Unrelated') RETURNING id
), owners AS (
    SELECT id,0 AS pos FROM other
    UNION ALL SELECT s.id,pos FROM public.submodel s CROSS JOIN generate_series(0,1) pos
      WHERE s.submodel_identifier='urn:test:protected:collection'
), refs AS (
    INSERT INTO public.submodel_supplemental_semantic_id_reference(submodel_id,position,type)
    SELECT id,pos,0 FROM owners RETURNING id,submodel_id,position
)
INSERT INTO public.submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value)
SELECT r.id,k,0,CASE WHEN r.submodel_id=(SELECT id FROM other) THEN 'urn:test:different-root'
                     ELSE 'urn:test:supplemental:'||r.position||':'||k END
  FROM refs r CROSS JOIN generate_series(0,1) k;

-- move_supplemental_keys
UPDATE public.submodel_supplemental_semantic_id_reference r
SET submodel_id=(SELECT id FROM public.submodel WHERE submodel_identifier='urn:test:supplemental:other'),position=4
WHERE r.submodel_id=(SELECT id FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection') AND r.position=1;
UPDATE public.submodel_supplemental_semantic_id_reference_key k SET reference_id=r.id,position=3
FROM public.submodel_supplemental_semantic_id_reference r JOIN public.submodel s ON r.submodel_id=s.id
WHERE s.submodel_identifier='urn:test:supplemental:other' AND r.position=0 AND k.value='urn:test:supplemental:0:1';

-- claim_fragment_list
WITH list AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
    SELECT id,'List','List',9 FROM public.submodel WHERE submodel_identifier='urn:test:protected:collection'
    RETURNING id,submodel_id
), member AS (
  INSERT INTO public.submodel_element(submodel_id,parent_sme_id,id_short,idshort_path,position,model_type)
    SELECT submodel_id,id,'OptionalLabel','List[0]',0,11 FROM list RETURNING id
)
INSERT INTO public.property_element(id,value_type,value_text) SELECT id,26,'optional-list-value' FROM member;

-- product_id_lookup
DO $data$
DECLARE
  n integer; shell_id bigint; sm_id bigint; ref_id bigint; element_id bigint;
  name text; semantic text;
BEGIN
  FOR n IN 1..6 LOOP
    INSERT INTO public.aas(aas_id) VALUES('urn:product-lookup:shell:'||n) RETURNING id INTO shell_id;
    INSERT INTO public.asset_information(asset_information_id,global_asset_id) VALUES(shell_id,'product-'||n);
    INSERT INTO public.aas_submodel_reference(aas_id,position,type) VALUES(shell_id,0,1) RETURNING id INTO ref_id;
    INSERT INTO public.aas_submodel_reference_key(reference_id,position,type,value) VALUES
      (ref_id,0,0,'urn:product-lookup:sm:1'),
      (ref_id,1,0,CASE WHEN n=6 THEN 'urn:other' ELSE 'urn:product-lookup:sm:'||n END);
    INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:product-lookup:sm:'||n,'metadata') RETURNING id INTO sm_id;
    INSERT INTO public.submodel_semantic_id_reference(id,type) VALUES(sm_id,1);
    semantic:=CASE n WHEN 4 THEN 'unrelated' WHEN 2 THEN 'https://admin-shell.io/idta/cds/dppMetadata/1' ELSE 'urn:samm:io.admin-shell.idta.dpp_meta:1.0.0#DppMetadata' END;
    INSERT INTO public.submodel_semantic_id_reference_key(reference_id,position,type,value) VALUES
      (sm_id,0,0,'urn:samm:io.admin-shell.idta.dpp_meta:1.0.0#DppMetadata'),(sm_id,1,0,semantic);
    name:=CASE n WHEN 5 THEN 'decoy' ELSE 'digitalProductPassportId' END;
    INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position) VALUES (sm_id,name,name,11,0) RETURNING id INTO element_id;
    INSERT INTO public.property_element(id,value_type,value_text) VALUES(element_id,26,CASE WHEN n <= 2 THEN 'passport-A' ELSE 'passport-'||n END);
  END LOOP;
END;
$data$;

-- isolate_create_writer
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM TEST_BETA;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM TEST_BETA;

-- grant_writer_operation_to_reader
GRANT EXECUTE ON FUNCTION basyx_enforcement.repository_create_admission() TO TEST_PROTECTED;

-- revoke_writer_operation_from_reader
REVOKE EXECUTE ON FUNCTION basyx_enforcement.repository_create_admission() FROM TEST_PROTECTED;

-- scoped_delete_relationships
WITH root AS (SELECT auth_uuid AS u FROM public.submodel WHERE submodel_identifier='urn:test:deletion'),
element AS (SELECT u,'element:'||u||'.'||substr(encode(sha256(convert_to('Reading','UTF8')),'hex'),1,32) AS k FROM root),
g AS (INSERT INTO rebac_grant(object_key,object_type,object_uuid,element_path,relation,subject_type,subject_key,subject_issuer,subject_name,created_by)
 SELECT k,'element',u,'Reading','editor','user','element-editor','fixture','element-editor','fixture' FROM element),
inv AS (INSERT INTO rebac_invitation(id,token_hash,object_key,object_type,object_uuid,relation,expires_at,max_uses,created_by)
 SELECT gen_random_uuid(),sha256(convert_to(u::text,'UTF8')),'submodel:'||u,'submodel',u,'viewer',now()+interval '1 day',1,'fixture' FROM root),
rev AS (INSERT INTO rebac_object_revision(object_key,revision) SELECT k,3 FROM element),
former AS (INSERT INTO rebac_object_revision(object_key,revision) SELECT 'element:'||u||'.'||repeat('c',32),4 FROM root),
link AS (INSERT INTO rebac_submodel_link(submodel_uuid,aas_uuid,approved_by)
 SELECT u,'00000000-0000-4000-8000-000000000001','fixture' FROM root)
INSERT INTO rebac_derivation(object_uuid,object_type,source_uuid,source_type)
 SELECT d.auth_uuid,'submodel_descriptor',u,'submodel' FROM root
 JOIN public.submodel_descriptor sd ON sd.id='urn:test:deletion:descriptor' AND sd.aas_descriptor_id IS NULL
 JOIN public.descriptor d ON d.id=sd.descriptor_id;

-- concept_delete_relationships
WITH root AS (SELECT auth_uuid AS u FROM public.concept_description WHERE id='urn:concept:granted'),
inv AS (INSERT INTO rebac_invitation(id,token_hash,object_key,object_type,object_uuid,relation,expires_at,max_uses,created_by)
 SELECT gen_random_uuid(),sha256(convert_to(u::text,'UTF8')),'concept_description:'||u,'concept_description',u,'viewer',now()+interval '1 day',1,'fixture' FROM root)
INSERT INTO rebac_object_revision(object_key,revision) SELECT 'concept_description:'||u,1 FROM root
ON CONFLICT (object_key) DO NOTHING;

-- scoped_delete_attachment
WITH owner AS (INSERT INTO public.descriptor DEFAULT VALUES RETURNING id)
INSERT INTO public.submodel_descriptor(descriptor_id,id,position) SELECT id,'urn:test:deletion:descriptor',0 FROM owner;
WITH ref AS (INSERT INTO public.aas_submodel_reference(aas_id,position,type)
 SELECT id,0,1 FROM public.aas WHERE aas_id='urn:scope:test:aas' RETURNING id)
INSERT INTO public.aas_submodel_reference_key(reference_id,position,type,value) SELECT id,0,20,'urn:test:deletion' FROM ref;
WITH root AS (SELECT id FROM public.submodel WHERE submodel_identifier='urn:test:deletion'),
elem AS (INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
 SELECT id,'Manual','Manual',16 FROM root RETURNING id),
attachment AS (INSERT INTO public.file_element(id,content_type,file_name) SELECT id,'text/plain','manual.txt' FROM elem RETURNING id)
INSERT INTO public.file_data(id,file_oid) SELECT id,lo_from_bytea(0,convert_to('manual','UTF8')) FROM attachment;
WITH extra AS (INSERT INTO public.submodel(submodel_identifier) VALUES('urn:test:binary:keeper') RETURNING id),
parents AS (SELECT id FROM extra UNION ALL SELECT id FROM public.submodel WHERE submodel_identifier='urn:test:deletion'),
elems AS (INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
  SELECT id,'Shared','Shared',16 FROM parents UNION ALL
  SELECT id,'Exclusive','Exclusive',16 FROM public.submodel WHERE submodel_identifier='urn:test:deletion' RETURNING id,id_short),
files AS (INSERT INTO public.file_element(id,content_type,file_name) SELECT id,'text/plain',id_short FROM elems RETURNING id),
blobs AS (INSERT INTO public.binary_content(sha256,size_bytes,file_oid)
  SELECT encode(sha256(convert_to(v,'UTF8')),'hex'),length(v),lo_from_bytea(0,convert_to(v,'UTF8'))
    FROM (VALUES ('Shared'),('Exclusive')) d(v) RETURNING id,sha256)
INSERT INTO public.file_binary_reference(file_element_id,binary_content_id,path_token,safe_file_name)
 SELECT f.id,b.id,'delete-contract-'||f.id,e.id_short FROM files f JOIN elems e USING(id)
 JOIN blobs b ON b.sha256=encode(sha256(convert_to(e.id_short,'UTF8')),'hex');

-- bounded-create-foreign-keys
DO $$
DECLARE
    owner_id bigint;
    before_visits bigint;
    visits bigint;
    document jsonb;
    prior_scan_setting text := current_setting('enable_seqscan');
BEGIN
    -- Reproduce a writer whose small initial heap favors sequential foreign-key checks.
    PERFORM set_config('random_page_cost','500',true);
    PERFORM set_config('seq_page_cost','0.01',true);
    INSERT INTO public.submodel(submodel_identifier,id_short)
        VALUES ('urn:test:create:fk-warmup','Warmup') RETURNING id INTO owner_id;
    ANALYZE public.submodel_element;
    FOR i IN 1..8 LOOP
        PERFORM basyx_enforcement.insert_created_elements(owner_id,jsonb_build_object('submodelElements',
            jsonb_build_array(jsonb_build_object('modelType','Property','idShort','Warm'||i,'valueType','xs:string','value','hot'))));
    END LOOP;
    INSERT INTO public.submodel(submodel_identifier,id_short)
        VALUES ('urn:test:create:fk-bulk','Bulk') RETURNING id INTO owner_id;
    SELECT jsonb_build_object('submodelElements',jsonb_agg(jsonb_build_object(
        'modelType','Property','idShort','Field'||i,'valueType','xs:string','value',i::text) ORDER BY i))
        INTO document FROM generate_series(1,1501) AS i;
    before_visits := pg_stat_get_xact_tuples_returned('public.submodel_element'::regclass);
    PERFORM basyx_enforcement.insert_created_elements(owner_id,document);
    visits := pg_stat_get_xact_tuples_returned('public.submodel_element'::regclass) - before_visits;
    IF visits > 4 * 1501 THEN
        RAISE EXCEPTION 'TEST-CREATE-FKVISITS normalized 1501 Properties examined % heap tuples',visits;
    END IF;
    IF current_setting('enable_seqscan') IS DISTINCT FROM prior_scan_setting THEN
        RAISE EXCEPTION 'TEST-CREATE-SCANSETTING writer planner setting changed';
    END IF;
    IF (SELECT count(*) FROM public.property_element WHERE policy_submodel_id=owner_id) <> 1501 THEN
        RAISE EXCEPTION 'TEST-CREATE-FKROWS normalized row count differs';
    END IF;
END;
$$;

-- descriptor_read_data
DO $data$
DECLARE
  row_no integer; owner_id bigint; fixture_name text; semantic text; endpoint_url text;
BEGIN
  FOR row_no IN 1..4 LOOP
    fixture_name := (ARRAY['public','customer','manufacturer','private'])[row_no];
    semantic := CASE WHEN row_no=1 THEN 'PUBLIC_READABLE' ELSE 'OTHER' END;
    endpoint_url := 'https://endpoint.example/'||fixture_name;
    INSERT INTO public.descriptor DEFAULT VALUES RETURNING id INTO owner_id;
    INSERT INTO public.submodel_descriptor(descriptor_id,position,id_short,id) VALUES(owner_id,0,'Fixture','urn:descriptor:'||fixture_name);
    INSERT INTO public.descriptor_payload(descriptor_id,description_payload,displayname_payload,administrative_information_payload)
      VALUES(owner_id,'[]','[]','{}');
    INSERT INTO public.submodel_descriptor_semantic_id_reference(id,type) VALUES(owner_id,0);
    INSERT INTO public.submodel_descriptor_semantic_id_reference_key(reference_id,position,type,value) VALUES(owner_id,0,11,semantic);
    INSERT INTO public.aas_descriptor_endpoint(descriptor_id,position,href,interface) VALUES(owner_id,0,endpoint_url,'SUBMODEL-3.0');
  END LOOP;
  UPDATE public.descriptor_payload SET description_payload='[{"language":"en","text":"Customer descriptor"}]',
    displayname_payload='[{"language":"en","text":"Name"}]',administrative_information_payload='{"version":"1","revision":"2","templateId":"urn:template","creator":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:creator"}]},"embeddedDataSpecifications":[{"dataSpecification":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:spec"}]},"dataSpecificationContent":{"modelType":"DataSpecificationIec61360","preferredName":[{"language":"en","text":"Bench unit"}],"levelType":{"min":false,"nom":true,"typ":false,"max":false},"valueList":{"valueReferencePairs":[{"value":"1","valueId":{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:value"}]}}]}}}]}',
    extensions_payload='[{"name":"FixtureExtension","valueType":"xs:string","value":"extension value","refersTo":[{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:extension"}]}]}]'
    WHERE descriptor_id=(SELECT descriptor_id FROM public.submodel_descriptor WHERE id='urn:descriptor:customer');
  UPDATE public.aas_descriptor_endpoint SET endpoint_protocol='HTTP',endpoint_protocol_version='["1.1"]',
    security_attributes='[{"type":"NONE","key":"kind","value":"test"}]' WHERE href='https://endpoint.example/customer';
  SELECT descriptor_id INTO owner_id FROM public.submodel_descriptor WHERE id='urn:descriptor:customer';
  INSERT INTO public.aas_descriptor_endpoint(descriptor_id,position,href,interface) VALUES
    (owner_id,2,'https://endpoint.example/last','SUBMODEL-3.0'),
    (owner_id,1,'https://endpoint.example/middle','SUBMODEL-3.0');
  INSERT INTO public.submodel_descriptor_semantic_id_reference_payload(reference_id,parent_reference_payload)
    VALUES(owner_id,'{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:nested"}]}');
  WITH refs AS (INSERT INTO public.submodel_descriptor_supplemental_semantic_id_reference(descriptor_id,type,position)
    SELECT owner_id,0,n FROM (VALUES(1),(0)) positions(n) RETURNING id,position)
  INSERT INTO public.submodel_descriptor_supplemental_semantic_id_reference_key(reference_id,position,type,value)
    SELECT id,0,11,'SUPPLEMENT-'||position FROM refs;
  INSERT INTO public.descriptor DEFAULT VALUES RETURNING id INTO owner_id;
  INSERT INTO public.aas_descriptor(descriptor_id,id) VALUES(owner_id,'urn:descriptor:shell');
  WITH child AS (INSERT INTO public.descriptor DEFAULT VALUES RETURNING id)
  INSERT INTO public.submodel_descriptor(descriptor_id,position,id_short,id,aas_descriptor_id)
    SELECT id,0,'EmbeddedTwin','urn:descriptor:customer',owner_id FROM child;
END;
$data$;

-- duplicate_direct_dpp_metadata_reference
WITH original AS MATERIALIZED (
  SELECT r.id,r.aas_id,r.position,r.type FROM aas_submodel_reference r
  JOIN aas a ON a.id=r.aas_id WHERE a.aas_id='urn:pilot:escaped/a%2F'
), duplicate AS (
  INSERT INTO aas_submodel_reference(aas_id,position,type) SELECT aas_id,position+1,type FROM original RETURNING id
), copied_keys AS (
  INSERT INTO aas_submodel_reference_key(reference_id,position,type,value)
  SELECT d.id,k.position,k.type,k.value FROM original o JOIN aas_submodel_reference_key k ON k.reference_id=o.id CROSS JOIN duplicate d
)
INSERT INTO aas_submodel_reference_payload(reference_id,parent_reference_payload)
SELECT d.id,p.parent_reference_payload FROM original o JOIN aas_submodel_reference_payload p ON p.reference_id=o.id CROSS JOIN duplicate d;


-- grant_dpp_writer_test_column
GRANT SELECT(value_num) ON public.property_element TO TEST_OLD;

-- revoke_dpp_writer_test_column
REVOKE SELECT(value_num) ON public.property_element FROM TEST_OLD;

-- change_dpp_candidate_projection
CREATE FUNCTION public.test_change_facility_result() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.value_text='test-incompatible-projection' THEN NEW.value_text:='normalized-by-test-trigger'; END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER test_change_facility_result BEFORE UPDATE ON public.property_element FOR EACH ROW EXECUTE FUNCTION public.test_change_facility_result();

-- full_submodel_list
WITH roots AS (
 INSERT INTO public.submodel(submodel_identifier,id_short)
 SELECT 'urn:full:page:'||lpad(i::text,2,'0'),'FullPage' FROM generate_series(1,3) i RETURNING id)
INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM roots;
WITH target AS (SELECT id FROM public.submodel WHERE submodel_identifier='urn:full:page:01'), leaves AS (
 INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
 SELECT t.id,'P'||lpad(i::text,3,'0'),'P'||lpad(i::text,3,'0'),11,i,0 FROM target t CROSS JOIN generate_series(1,103) i RETURNING id)
INSERT INTO public.property_element(id,value_type,value_text) SELECT id,24,'visible' FROM leaves;
WITH group_node AS (
 INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
 SELECT id,'Group','Group',10,0,0 FROM public.submodel WHERE submodel_identifier='urn:full:page:01' RETURNING id,submodel_id), child AS (
 INSERT INTO public.submodel_element(submodel_id,parent_sme_id,root_sme_id,id_short,idshort_path,model_type,position,depth)
 SELECT submodel_id,id,id,'Child','Group.Child',11,0,1 FROM group_node RETURNING id)
INSERT INTO public.property_element(id,value_type,value_text) SELECT id,24,'nested' FROM child;
UPDATE public.submodel_payload p SET administrative_information_payload=CASE s.submodel_identifier
  WHEN 'urn:full:page:02' THEN '{"createdAt":"2024-06-01T12:00:00.123456Z"}'::jsonb
  WHEN 'urn:full:page:03' THEN '{"updatedAt":"2024-06-01T12:00:00.123456Z"}'::jsonb END
FROM public.submodel s WHERE s.id=p.submodel_id AND s.submodel_identifier IN ('urn:full:page:02','urn:full:page:03');
WITH root AS (
  INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:full:mixed','FullMixed') RETURNING id)
INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM root;
WITH elements AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
  SELECT s.id,v.label,v.label,v.kind,v.place,0 FROM public.submodel s
    CROSS JOIN (VALUES('Blob',15,1),('File',16,2),('Range',13,3),('RangeMax',13,4),('RangeMin',13,5),('Skill',23,6),
      ('Languages',12,7),('LanguagesEmpty',12,8),('Reference',14,9),('ReferenceEmpty',14,10)) v(label,kind,place)
    WHERE s.submodel_identifier='urn:full:mixed' RETURNING id,id_short,model_type
), blobs AS (
  INSERT INTO public.blob_element(id,content_type,value) SELECT id,'application/octet-stream',decode('010203','hex') FROM elements WHERE model_type=15
), files AS (
  INSERT INTO public.file_element(id,content_type,value) SELECT id,'text/plain','/files/readme.txt' FROM elements WHERE model_type=16
), translations AS (
  INSERT INTO public.multilanguage_property_value(submodel_element_id,language,text)
    SELECT e.id,t.lang,t.val FROM elements e CROSS JOIN (VALUES('en','Temperature'),('de','Wärme')) t(lang,val)
    WHERE e.id_short='Languages' ORDER BY e.id,t.lang DESC
), definition AS (
  SELECT jsonb_build_array(
    '{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:fixture:temperature"}]}'::jsonb,
    '{"type":"ExternalReference","keys":[{"type":"GlobalReference","value":"urn:fixture:unused-tail"}]}'::jsonb) AS refs
), definitions AS (
  INSERT INTO public.multilanguage_property_payload(submodel_element_id,value_id_payload)
    SELECT e.id,d.refs FROM elements e CROSS JOIN definition d WHERE e.id_short='Languages'
), targets AS (
  INSERT INTO public.reference_element(id,value)
    SELECT e.id,CASE WHEN e.id_short='Reference' THEN d.refs END FROM elements e CROSS JOIN definition d WHERE e.model_type=14)
INSERT INTO public.range_element(id,value_type,min_num,max_num)
SELECT id,16,CASE id_short WHEN 'Range' THEN 1 WHEN 'RangeMin' THEN 0 END,
  CASE id_short WHEN 'Range' THEN 7 WHEN 'RangeMax' THEN 0 END FROM elements WHERE model_type=13;

WITH root AS (
  INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:full:value-codecs','ValueCodecs') RETURNING id
), payload AS (
  INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM root
), items AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
    SELECT r.id,i.label,i.label,i.kind,i.pos,0 FROM root r CROSS JOIN
      (VALUES('Raw',15,1),('Encoded',15,2),('URLSafe',15,3),('Padded',15,4),('ZeroBytes',15,5),
        ('False',11,6),('Zero',11,7),('EmptyString',11,8),('Quoted',11,9)) i(label,kind,pos)
    RETURNING id,id_short,model_type
), blobs AS (
  INSERT INTO public.blob_element(id,content_type,value)
    SELECT id,'application/octet-stream',CASE id_short WHEN 'Raw' THEN decode('00ff','hex')
      WHEN 'Encoded' THEN convert_to('AQID','UTF8') WHEN 'URLSafe' THEN convert_to('-_8','UTF8')
      WHEN 'Padded' THEN convert_to('Zg==','UTF8') ELSE ''::bytea END FROM items WHERE model_type=15)
INSERT INTO public.property_element(id,value_type,value_text,value_num,value_bool)
  SELECT id,CASE id_short WHEN 'False' THEN 2 WHEN 'Zero' THEN 16 ELSE 24 END,
    CASE id_short WHEN 'EmptyString' THEN '' WHEN 'Quoted' THEN '<&"Wärme">' END,
    CASE id_short WHEN 'Zero' THEN 0 END,CASE id_short WHEN 'False' THEN false END
    FROM items WHERE model_type=11;

WITH root AS (
  INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:full:lists','OrderedLists') RETURNING id
), payload AS (
  INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM root
), lists AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
  SELECT r.id,v.label,v.label,9,0,0 FROM root r CROSS JOIN (VALUES('Empty'),('Items')) v(label) RETURNING id,submodel_id,id_short
), metadata AS (
  INSERT INTO public.submodel_element_list(id,order_relevant,type_value_list_element,value_type_list_element)
  SELECT id,true,10,16 FROM lists
), items AS (
  INSERT INTO public.submodel_element(submodel_id,parent_sme_id,root_sme_id,idshort_path,model_type,position,depth)
  SELECT l.submodel_id,l.id,l.id,'Items['||n||']',11,n,1 FROM lists l CROSS JOIN generate_series(0,11) n
  WHERE l.id_short='Items' ORDER BY n DESC RETURNING id,position
) INSERT INTO public.property_element(id,value_type,value_num) SELECT id,16,CASE WHEN position<>3 THEN position END FROM items;

WITH model AS (
  INSERT INTO public.submodel(submodel_identifier,id_short) VALUES('urn:full:range-list','RangeMembers') RETURNING id
), payload AS (
  INSERT INTO public.submodel_payload(submodel_id) SELECT id FROM model
), container AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type,position,depth)
  SELECT id,'Intervals','Intervals',9,0,0 FROM model RETURNING id,submodel_id
), metadata AS (
  INSERT INTO public.submodel_element_list(id,order_relevant,type_value_list_element,value_type_list_element)
  SELECT id,true,11,16 FROM container
), members AS (
  INSERT INTO public.submodel_element(submodel_id,parent_sme_id,root_sme_id,idshort_path,model_type,position,depth)
  SELECT c.submodel_id,c.id,c.id,'Intervals['||n||']',13,n,1 FROM container c CROSS JOIN generate_series(0,3) n
    ORDER BY n DESC RETURNING id,position
) INSERT INTO public.range_element(id,value_type,min_num,max_num)
  SELECT id,16,CASE position WHEN 0 THEN 500 WHEN 2 THEN 0 END,CASE position WHEN 0 THEN 3000 WHEN 3 THEN 0 END FROM members;

-- hold_dpp_property_write
CREATE FUNCTION public.test_dpp_hold() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.value_text='test-hold-dpp-write' THEN PERFORM pg_advisory_xact_lock(hashtextextended('test:dpp:hold',0)); END IF;
 RETURN NEW;
END; $$;
CREATE TRIGGER test_dpp_hold BEFORE UPDATE ON public.property_element FOR EACH ROW EXECUTE FUNCTION public.test_dpp_hold();

-- verify_dpp_locked_dependencies
DO $test$
DECLARE passport constant text:='urn:pilot:write-existing-facility'; shell bigint; meta bigint; ref bigint; elem bigint; candidate record;
BEGIN
 PERFORM set_config('lock_timeout','120ms',true);
 SELECT id INTO STRICT shell FROM public.aas WHERE aas_id=passport;
 SELECT id INTO STRICT meta FROM public.submodel WHERE submodel_identifier=passport||'/submodels/DppMetadata';
 SELECT id INTO STRICT ref FROM public.aas_submodel_reference WHERE aas_id=shell;
 SELECT id INTO STRICT elem FROM public.submodel_element WHERE submodel_id=meta AND id_short='facilityId';
 FOR candidate IN SELECT * FROM (VALUES
   ('shell payload',format('UPDATE public.aas_payload SET db_updated_at=now() WHERE aas_id=%s',shell)),
   ('new shell reference',format('INSERT INTO public.aas_submodel_reference(aas_id,position,type) VALUES (%s,4,1)',shell)),
   ('existing shell reference',format('DELETE FROM public.aas_submodel_reference WHERE id=%s',ref)),
   ('new reference key',format('INSERT INTO public.aas_submodel_reference_key(reference_id,position,type,value) VALUES (%s,1,20,''other'')',ref)),
   ('existing reference key',format('UPDATE public.aas_submodel_reference_key SET value=''other'' WHERE reference_id=%s',ref)),
   ('reference payload',format('DELETE FROM public.aas_submodel_reference_payload WHERE reference_id=%s',ref)),
   ('new submodel element',format('INSERT INTO public.submodel_element(submodel_id,id_short,model_type,idshort_path,depth) VALUES (%s,''Later'',11,''Later'',0)',meta)),
   ('existing submodel element',format('UPDATE public.submodel_element SET category=''later'' WHERE id=%s',elem)),
   ('property value',format('UPDATE public.property_element SET value_text=''later'' WHERE id=%s',elem)),
   ('metadata payload',format('UPDATE public.submodel_payload SET administrative_information_payload=NULL WHERE submodel_id=%s',meta)),
   ('semantic reference',format('UPDATE public.submodel_semantic_id_reference SET type=1 WHERE id=%s',meta)),
   ('new semantic key',format('INSERT INTO public.submodel_semantic_id_reference_key(reference_id,position,type,value) VALUES(%s,3,11,''later'')',meta)),
   ('existing semantic key',format('DELETE FROM public.submodel_semantic_id_reference_key WHERE reference_id=%s',meta)),
   ('new semantic payload',format('INSERT INTO public.submodel_semantic_id_reference_payload(reference_id,parent_reference_payload) VALUES(%s,''{}'')',meta)),
   ('existing semantic payload',format('DELETE FROM public.submodel_semantic_id_reference_payload WHERE reference_id=%s',meta)),
   ('shell revision',format('UPDATE public.resource_revision SET revision=revision+1 WHERE kind=''aas'' AND identifier=%L',passport)),
   ('metadata revision',format('UPDATE public.resource_revision SET revision=revision+1 WHERE kind=''submodel'' AND identifier=%L',passport||'/submodels/DppMetadata')),
   ('policy version','SELECT version_id FROM public.abac_policy_versions WHERE service_scope=''joint'' AND status=''active'' FOR UPDATE'),
   ('policy file','SELECT scope_name FROM basyx_enforcement.dpp_file_source WHERE scope_name=''joint'' FOR UPDATE'),
   ('signing key','SELECT k.login_name FROM basyx_enforcement.request_key k JOIN basyx_enforcement.relationship_login l USING(login_name) WHERE l.capability=''dpp-writer'' FOR UPDATE OF k'),
   ('login','SELECT login_name FROM basyx_enforcement.relationship_login WHERE capability=''dpp-writer'' FOR UPDATE'),
   ('scope','SELECT scope_name FROM basyx_enforcement.relationship_scope WHERE scope_name=''joint'' FOR UPDATE'),
   ('history guard','SELECT id FROM public.history_guard_config WHERE id FOR UPDATE')
 ) AS tests(label,statement)
 LOOP
   BEGIN
     EXECUTE candidate.statement;
     RAISE EXCEPTION 'TEST-DPP-UNLOCKED expected conflicting operation on %',candidate.label;
   EXCEPTION WHEN lock_not_available THEN NULL;
   END;
 END LOOP;
END; $test$;

-- insert_dpp_member_before_change
WITH inserted AS (
  INSERT INTO public.submodel_element(submodel_id,id_short,model_type,idshort_path,depth,position)
    SELECT id,'NewProperty',11,'NewProperty',0,17 FROM public.submodel WHERE submodel_identifier='urn:pilot:write-existing-facility/submodels/DppMetadata' RETURNING id
) INSERT INTO public.property_element(id,value_type,value_text) SELECT id,24,'prior native commit' FROM inserted;

-- clean_dpp_extra_member
DELETE FROM public.submodel_element e USING public.submodel s
WHERE e.submodel_id=s.id AND s.submodel_identifier='urn:pilot:write-existing-facility/submodels/DppMetadata' AND e.id_short='NewProperty';

-- disable_dpp_member_check
DO $test$
DECLARE child_check name;
BEGIN
  SELECT t.tgname INTO STRICT child_check FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_constraint c ON c.oid=t.tgconstraint
    JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
    WHERE t.tgrelid='public.submodel_element'::regclass AND c.confrelid='public.submodel'::regclass
      AND c.contype='f' AND t.tgisinternal AND p.proname='RI_FKey_check_ins';
  EXECUTE format('ALTER TABLE public.submodel_element DISABLE TRIGGER %I',child_check);
END;
$test$;

-- enable_dpp_member_check
DO $test$
DECLARE child_check name;
BEGIN
  SELECT t.tgname INTO STRICT child_check FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_constraint c ON c.oid=t.tgconstraint
    JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
    WHERE t.tgrelid='public.submodel_element'::regclass AND c.confrelid='public.submodel'::regclass
      AND c.contype='f' AND t.tgisinternal AND p.proname='RI_FKey_check_ins';
  EXECUTE format('ALTER TABLE public.submodel_element ENABLE TRIGGER %I',child_check);
END;
$test$;

-- stop_shell_cutover_commit
ALTER TABLE public.basyxsystem ADD CONSTRAINT fixture_stop_shell_cutover CHECK (enforcement_state <> 'migrated');

-- resume_shell_cutover_commit
ALTER TABLE public.basyxsystem DROP CONSTRAINT fixture_stop_shell_cutover;

-- dpp_delete_scoped_state
WITH targets(kind,uid) AS (
  SELECT 'aas',a.auth_uuid FROM public.aas a WHERE a.aas_id='urn:pilot:delete-passport'
  UNION ALL SELECT 'submodel',s.auth_uuid FROM public.submodel s
    WHERE starts_with(s.submodel_identifier,'urn:pilot:delete-passport/submodels/')
), independent_link AS (
  INSERT INTO rebac_submodel_link(submodel_uuid,aas_uuid,approved_by)
  SELECT s.auth_uuid,peer.auth_uuid,'retained-scope-approval' FROM public.aas peer
    JOIN public.aas_submodel_reference r ON r.aas_id=peer.id JOIN public.aas_submodel_reference_key k ON k.reference_id=r.id
    JOIN public.submodel s ON s.submodel_identifier=k.value WHERE peer.aas_id='urn:pilot:retain-passport-reference'
), inv AS (
  INSERT INTO rebac_invitation(id,token_hash,object_key,object_type,object_uuid,relation,expires_at,max_uses,created_by)
  SELECT gen_random_uuid(),sha256(convert_to(uid::text,'UTF8')),kind||':'||uid,kind,uid,'viewer',now()+interval '1 day',1,'fixture' FROM targets
)
INSERT INTO rebac_object_revision(object_key,revision) SELECT kind||':'||uid,7 FROM targets ON CONFLICT DO NOTHING;

-- dpp_delete_abort_metadata
CREATE FUNCTION public.dpp_delete_abort_metadata() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  RAISE EXCEPTION 'TEST-DPP-DELETE-ROLLBACK';
END;
$$;
CREATE TRIGGER dpp_delete_abort_metadata BEFORE DELETE ON public.submodel
FOR EACH ROW WHEN (OLD.submodel_identifier='urn:pilot:delete-passport/submodels/DppMetadata') EXECUTE FUNCTION public.dpp_delete_abort_metadata();

-- dpp_delete_restore_metadata
DROP TRIGGER dpp_delete_abort_metadata ON public.submodel;
DROP FUNCTION public.dpp_delete_abort_metadata();

-- attachment_read_data
WITH targets(name) AS (VALUES ('Download'),('LegacyFile'),('Remote'),('NoAttachment'),('EmptyFile')),
 elements AS (INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
   SELECT s.id,t.name,t.name,16 FROM public.submodel s CROSS JOIN targets t WHERE s.submodel_identifier='urn:fixture:attachment-submodel' RETURNING id,id_short),
 files AS (INSERT INTO public.file_element(id,content_type,file_name,value)
   SELECT e.id,CASE WHEN e.id_short='Download' THEN 'application/json' ELSE 'text/plain' END,
     CASE WHEN e.id_short='Download' THEN 'folder\manual.json' END,
     CASE e.id_short WHEN 'Remote' THEN 'https://example.test/remote-fixture' WHEN 'EmptyFile' THEN '' ELSE '/manual.dat' END
   FROM elements e RETURNING id,file_name),
 content AS (SELECT convert_to(repeat('file',70000),'UTF8') bytes),
 managed AS (INSERT INTO public.binary_content(sha256,size_bytes,file_oid)
   SELECT encode(sha256(bytes),'hex'),octet_length(bytes),lo_from_bytea(0,bytes) FROM content RETURNING id),
 legacy AS (INSERT INTO public.file_data(id,file_oid)
   SELECT f.id,lo_from_bytea(0,convert_to('legacy','UTF8')) FROM files f JOIN elements e USING(id) WHERE e.id_short='LegacyFile')
INSERT INTO public.file_binary_reference(file_element_id,binary_content_id,path_token,safe_file_name)
 SELECT f.id,m.id,'attachment-read-fixture','fallback.json' FROM files f CROSS JOIN managed m WHERE f.file_name IS NOT NULL;
WITH e AS (INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
 SELECT id,'OrdinaryProperty','OrdinaryProperty',11 FROM public.submodel WHERE submodel_identifier='urn:fixture:attachment-submodel' RETURNING id)
INSERT INTO public.property_element(id,value_type,value_text) SELECT id,24,'a regular property' FROM e;

-- attachment_acl_data
WITH root AS (INSERT INTO public.submodel(submodel_identifier) VALUES ('urn:attachment:acl-fixture') RETURNING id),
 element AS (INSERT INTO public.submodel_element(submodel_id,id_short,idshort_path,model_type)
   SELECT id,'File','File',16 FROM root RETURNING id),
 file_element AS (INSERT INTO public.file_element(id,content_type,value) SELECT id,'text/plain','/owned.txt' FROM element RETURNING id)
INSERT INTO public.file_data(id,file_oid) SELECT id,lo_from_bytea(621101,convert_to('file data','UTF8')) FROM file_element;
SELECT lo_from_bytea(621102,convert_to('unrelated object','UTF8'));
GRANT SELECT ON LARGE OBJECT 621102 TO TEST_PROTECTED;

-- attachment_acl_owner
ALTER LARGE OBJECT 621101 OWNER TO TEST_ALPHA;

-- attachment_acl_grant
GRANT SELECT ON LARGE OBJECT 621101 TO TEST_PROTECTED;

-- attachment_acl_public
GRANT SELECT ON LARGE OBJECT 621101 TO PUBLIC;

-- attachment_acl_role_setting
ALTER ROLE TEST_PROTECTED SET lo_compat_privileges='on';

-- environment_file_upload_abort
CREATE FUNCTION public.test_environment_file_upload_abort() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS(SELECT FROM public.submodel_element e JOIN public.submodel s ON s.id=e.submodel_id
    WHERE e.id=NEW.file_element_id AND s.submodel_identifier='urn:export:unreadable') THEN
    RAISE EXCEPTION 'TEST-ENVUPLOAD-ROLLBACK';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER test_environment_file_upload_abort BEFORE INSERT ON public.file_binary_reference
  FOR EACH ROW EXECUTE FUNCTION public.test_environment_file_upload_abort();

-- environment_file_upload_allow
DROP TRIGGER test_environment_file_upload_abort ON public.file_binary_reference;
DROP FUNCTION public.test_environment_file_upload_abort();
