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

package integration_tests

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	auth "github.com/eclipse-basyx/basyx-go-components/internal/common/security"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

type environmentReadClient struct {
	base  string
	issue func(string, string, time.Time) string
}

func (c environmentReadClient) request(t *testing.T, subject, method, path string, body []byte, conditionalTag string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + c.issue(subject, "environment-read", time.Now().Add(time.Hour))}
	if conditionalTag != "" {
		if method == http.MethodDelete {
			headers["If-Match"] = conditionalTag
		} else {
			headers["If-None-Match"] = conditionalTag
		}
	}
	return testenv.DoHTTP(t, method, c.base+path, body, headers)
}

func TestEnvironmentProcessUsesOnlyScopedReadOperations(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, fixture := range []string{"collection_data", "full_submodel_list", "representation_metadata", "identifier_data", "descriptor_read_data", "restrict_policy_follower", "isolated_admin_publisher"} {
		require.NoError(t, f.executeFixture(t.Context(), f.db, fixture))
	}
	// The element-only fixture omits the root payload used by the normal Submodel query.
	root := dialect.From("public.submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier))
	insert, args, err := dialect.Insert("public.submodel_payload").Cols("submodel_id").FromQuery(root).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), insert, args...)
	require.NoError(t, err)
	seedRootMetadata(t, f, metadataID)
	seedSubmodelReferenceList(t, f)
	seedSubmodelPathList(t, f)
	seedAddressedPathShape(t, f)
	storeShellReferenceFixture(t, f, shellReferenceID, "Primary")
	seedLinkedReference(t, f)
	storeDecoratedAssetFixture(t, f)
	storeShellIdentifierModels(t, f)
	storeConceptQueryModels(t, f)
	storeShellDescriptorModels(t, f)
	storeShellDescriptorPoint(t, f)
	keys := f.installReadKeys(t, f.protected, f.old)
	scopes := f.split()
	scopes[0].StartupPublisher = f.alpha
	scopes[0].Managers = []string{f.old}
	companyLogin := strings.TrimSuffix(f.alpha, "_a") + "_m"
	scopes[0].CompanyLogins = []string{companyLogin}
	scopes[0].Controllers, scopes[0].ProtectedReaders, scopes[0].Readers = []string{f.reader}, []string{f.protected}, nil
	require.NoError(t, f.migrate(t, scopes...))
	basePath := "/submodels/" + common.EncodeString(collectionIdentifier) + "/submodel-elements/C.Group"
	publisher, err := abacpolicy.NewRepository(f.service(t, f.alpha, "alpha"), "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	rules := []map[string]any{
		elementReadTestRule("reader", "/submodels/*"),
		elementReadTestRule("reader", "/query/submodels"),
		elementReadTestRule("fullReader", "/submodels"),
		elementReadTestRule("pointMask", "/submodels/*", "$sme#value"),
		elementReadTestRule("fullMasked", "/submodels", "$sme#value"),
		elementReadTestRule("fullNameMasked", "/submodels", "$sm#idShort"),
		elementReadTestRule("rootKey", "/submodels/"+common.EncodeString(metadataID)+"/$metadata", "$sm#semanticId.keys[0]"),
		elementReadTestRule("rootMetadata", "/submodels/"+common.EncodeString(metadataID)+"/$metadata", "$sm#idShort", "$sm#semanticId"),
		elementReadTestRule("masked", basePath+"/$value", "$sme.C.Group.B#value"),
		elementReadTestRule("ref", basePath+".B/$reference", "$sme#idShort"),
		elementReadTestRule("pathMask", basePath+"/$path", "$sme.C.Group#value"),
	}
	selected := elementReadTestRule("fullSelected", "/submodels", "$sme#value")
	selected["FORMULA"] = map[string]any{"$and": []any{selected["FORMULA"], queryFieldEquals("$sm#id", "urn:full:page:01")}}
	rules = append(rules, selected)
	excluded := elementReadTestRule("elementPageOtherModel", "/submodels/*/submodel-elements")
	excluded["FORMULA"] = map[string]any{"$and": []any{excluded["FORMULA"], queryFieldEquals("$sm#idShort", "Absent")}}
	rules = append(rules, excluded)
	rules = append(rules, metadataPageRules()...)
	rules = append(rules, elementReadTestRule("values", valuePageRoute),
		elementReadTestRule("valuesMasked", valuePageRoute, "$sme#value"),
		elementReadTestRule("valuesNameHidden", valuePageRoute, "$sm#idShort"))

	rules = append(rules, submodelReferencePageRules()...)
	rules = append(rules, submodelPathListRules()...)
	rules = append(rules, topReferenceRules()...)
	rules = append(rules, topMetadataRules()...)
	rules = append(rules, descriptionRules()...)
	rules = append(rules, verificationRules()...)
	rules = append(rules, addressedPathRules()...)
	rules = append(rules, shellReferenceRules()...)
	rules = append(rules, descriptorContractRules()...)
	rules = append(rules, conceptIdentifierRules()...)
	rules = append(rules, shellDescriptorRules()...)
	rules = append(rules, shellDescriptorPointRules()...)
	rules = append(rules, embeddedDescriptorRules()...)
	rules = append(rules, linkedReferenceRules()...)
	rules = append(rules, attachmentReadRules()...)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "environment-process")
	require.NoError(t, err)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=true", "RLS_PV_BINDING_KEYS_PATH=", "RLS_PV_MANAGER_DSN=", "RLS_PV_MANAGER_BINDING_KEY_FILE=", "ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=alpha", "ABAC_POLICY_FILE_IMPORT=never",
		"REBAC_ENABLED=true", "OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "RLS_PV_BINDING_KEY_FILE=" + privateFile(t, dir, "reader.key", []byte(keys[f.protected])),
		"POSTGRES_DSN=" + policyProcessDSN(f, f.reader), "RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.protected)}
	binary := processBinary(t, "aasenvironmentservice")
	api := environmentReadClient{base: startPolicyService(t, binary, env), issue: issue}
	shellAPI := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasrepositoryservice"), env), issue: issue}
	verifyLinkedReferences(t, api, shellAPI)
	verifyLinkedMetadataProjection(t, f, keys[f.protected])
	verifyLinkedPathBinding(t, f, keys[f.protected])
	verifyLinkedPathReads(t, true, api, shellAPI)
	verifyLinkedDirectPathAliases(t, api)
	verifyLinkedValueReads(t, api, shellAPI)
	verifyLinkedFullReads(t, api, shellAPI)
	verifyLinkedElementPages(t, true, api, shellAPI)
	verifyLinkedElementPoints(t, true, api, shellAPI)
	verifyLinkedElementPointBinding(t, f, keys[f.protected])
	verifyLinkedElementSubtree(t, f, issuer, f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta"), api, shellAPI)
	verifyLinkedValueBinding(t, f, keys[f.protected])
	verifyLinkedTreePageBinding(t, f, keys[f.protected])
	verifyLinkedReferenceRevisionOwner(t, f, api, shellAPI)
	verifyLinkedReferenceGrants(t, f, issuer, f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta"), api, shellAPI)
	registryAPI := environmentReadClient{base: startPolicyService(t, processBinary(t, "submodelregistryservice"), env), issue: issue}
	verifyDescriptorServices(t, f, issuer, api, registryAPI)
	conceptAPI := environmentReadClient{base: startPolicyService(t, processBinary(t, "conceptdescriptionrepositoryservice"), env), issue: issue}
	verifyConceptQueries(t, f, issuer, api, conceptAPI)
	verifyConceptPageEnvelope(t, f, keys[f.protected])
	verifyConceptPageLookahead(t, f, conceptAPI)
	verifyConceptReferenceSelectorPagination(t, f, conceptAPI)
	aasRegistry := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasregistryservice"), env), issue: issue}
	dtr := environmentReadClient{base: startPolicyService(t, processBinary(t, "digitaltwinregistryservice"), env), issue: issue}
	discovery := environmentReadClient{base: startPolicyService(t, processBinary(t, "discoveryservice"), env), issue: issue}
	verifyShellSubjectPublication(t, publisher)
	verifyShellDescriptorQueries(t, api, aasRegistry, dtr)
	verifyShellDescriptorPoints(t, f, dtr, api, aasRegistry)
	verifyShellPointBinding(t, f, keys[f.protected])
	verifyShellDescriptorRelationships(t, f, issuer, dtr, api, aasRegistry)
	verifyShellDescriptorProfile(t, f, env)
	checkShellDescriptorBinding(t, f, keys[f.protected])
	verifyShellServicePair(t, f, issuer, api, shellAPI)
	verifyEnvironmentReads(t, api, basePath)
	managerEnv := slices.Concat(env, []string{"RLS_PV_MANAGER_DSN=" + policyProcessDSN(f, f.old),
		"RLS_PV_MANAGER_BINDING_KEY_FILE=" + privateFile(t, dir, "manager.key", []byte(keys[f.old]))})
	peer := environmentReadClient{base: startPolicyService(t, processBinary(t, filePublisherService), managerEnv), issue: issue}
	verifyEnvironmentReference(t, api, basePath)
	verifyEnvironmentReference(t, peer, basePath)
	verifyFullPagePair(t, f, issuer, api, peer)
	verifyFullPageLeafReferences(t, f, keys[f.protected])
	verifyPointSubmodelBinding(t, f, keys[f.protected])
	verifyMetadataPagePair(t, api, peer)
	verifySubmodelValuePages(t, api, peer)
	verifySubmodelRefScopes(t, f, issuer, keys[f.protected], api, peer)
	verifyPathListScope(t, f, issuer, api, peer)
	verifyAddressedPathScope(t, f, issuer, keys[f.protected], api, peer)
	for _, client := range []environmentReadClient{api, peer} {
		path := "/submodels/" + common.EncodeString(metadataID)
		mask := client.request(t, "rootMetadata", http.MethodGet, path+"/$metadata", nil, "")
		require.Equal(t, http.StatusOK, mask.Status, string(mask.Body))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(mask.Body, &doc))
		require.NotContains(t, doc, "semanticId")
		require.NotContains(t, doc, "idShort")
		require.NotContains(t, doc, "submodelElements")
		require.Contains(t, doc, "administration")
		key := client.request(t, "rootKey", http.MethodGet, path+"/$metadata", nil, "")
		require.Equal(t, http.StatusOK, key.Status, string(key.Body))
		require.NotContains(t, string(key.Body), "urn:test:primary:root")
		require.Contains(t, string(key.Body), "urn:test:payload:only")
		require.Contains(t, string(key.Body), "Field")
		tag := mask.Header.Get("ETag")
		require.NotEmpty(t, tag)
		require.Equal(t, http.StatusNotModified, client.request(t, "rootMetadata", http.MethodGet, path+"/$metadata", nil, tag).Status)
		require.Equal(t, http.StatusForbidden, client.request(t, "rootMetadata", http.MethodGet, path+"/$reference", nil, "").Status)
	}
	for _, client := range []environmentReadClient{api, peer} {
		got := client.request(t, "reader", http.MethodGet, basePath+"/$path?level=core", nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		require.JSONEq(t, `["C.Group","C.Group.A","C.Group.B"]`, string(got.Body))
		tag := got.Header.Get("ETag")
		require.NotEmpty(t, tag)
		same := client.request(t, "reader", http.MethodGet, basePath+"/$path?level=core", nil, tag)
		require.Equal(t, http.StatusNotModified, same.Status)
		require.Empty(t, same.Body)
		masked := client.request(t, "pathMask", http.MethodGet, basePath+"/$path", nil, "")
		require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
		require.JSONEq(t, `["C.Group"]`, string(masked.Body))
	}
	verifyEnvironmentRelationships(t, f, api, peer, issuer, basePath)
	verifyEnvironmentRoleAdmission(t, f, binary, env)
	storeAddressedEmbeddedDescriptors(t, f)
	for _, client := range []environmentReadClient{api, aasRegistry, dtr} {
		verifyAddressedEmbedded(t, client)
		verifyEmbeddedDescriptorPage(t, client)
	}
	verifyEmbeddedDescriptorScopes(t, f, issuer, api, aasRegistry)
	clients := []descriptionProcess{
		{"Environment", api, "/DiscoveryServiceSpecification/SSP-001"}, {"Shell", shellAPI, "/AssetAdministrationShellRepositoryServiceSpecification/SSP-001"},
		{"Submodel", peer, "/SubmodelRepositoryServiceSpecification/SSP-001"}, {"Concept", conceptAPI, "/ConceptDescriptionRepositoryServiceSpecification/SSP-001"},
		{"AAS Registry", aasRegistry, "/AssetAdministrationShellRegistryServiceSpecification/SSP-001"}, {"SM Registry", registryAPI, "/SubmodelRegistryServiceSpecification/SSP-001"},
		{"DTR", dtr, "/DiscoveryServiceSpecification/SSP-001"}, {"Discovery", discovery, "/DiscoveryServiceSpecification/SSP-001"},
	}
	packages := verifyPackageDescriptions(t, env, api.issue)
	clients = append(clients, packages...)
	verifyDescriptionReads(t, clients)
	seedOrdinaryAttachmentReads(t, f)
	verifyOrdinaryAttachmentReads(t, api, shellAPI, peer)
	checkVerificationMounts(t, clients)
	companyEnv := []string{"POSTGRES_DSN=" + policyProcessDSN(f, companyLogin), "RLS_PV_ENABLED=true",
		"ABAC_ENABLED=true", "ABAC_POLICY_SCOPE=" + scopes[0].Name, "REBAC_ENABLED=true"}
	checkVerificationFormatsAndLimits(t, f, env, companyEnv, packages[0].client)
	verifyDescriptionBinding(t, f, keys[f.protected])
	verifyFiniteQueryAdmissionRotation(t, publisher, dtr)
	checkDescriptionSQL(t, f, keys[f.protected], "descriptionReader", false)
	verifyDescriptionRotation(t, publisher, clients)
	for _, client := range clients {
		checkVerificationStatus(t, client.client, "verificationExecute", http.StatusForbidden)
	}
}

func verifyFiniteQueryAdmissionRotation(t *testing.T, publisher *abacpolicy.Repository, client environmentReadClient) {
	t.Helper()
	const nextReader = "afterRegistryRotation"
	route := auth.ShellDescriptorQueryPattern
	malformed := []byte("{")
	require.Equal(t, http.StatusBadRequest, client.request(t, "registryAll", http.MethodPost, route, malformed, "").Status)
	require.Equal(t, http.StatusForbidden, client.request(t, nextReader, http.MethodPost, route, malformed, "").Status)
	raw, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": []map[string]any{elementReadTestRule(nextReader, route)}}})
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), raw, "finite-admission-rotation")
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return client.request(t, nextReader, http.MethodPost, route, malformed, "").Status == http.StatusBadRequest &&
			client.request(t, "registryAll", http.MethodPost, route, malformed, "").Status == http.StatusForbidden
	}, 10*time.Second, 50*time.Millisecond)
	status, body := shellDescriptorRequest(t, client, nextReader, shellDescriptorIDs[:1], "", "")
	assertIdentifierResponse(t, status, body, shellDescriptorIDs[:1], "")
}

func (f *scopeFixture) installReadKeys(t *testing.T, logins ...string) map[string]string {
	t.Helper()
	keys := map[string]string{}
	for _, login := range logins {
		key := make([]byte, 32)
		_, err := rand.Read(key)
		require.NoError(t, err)
		keys[login] = hex.EncodeToString(key)
	}
	raw, err := json.Marshal(keys)
	require.NoError(t, err)
	f.bindingKeysPath = privateFile(t, t.TempDir(), "keys.json", raw)
	return keys
}

func verifyEnvironmentReads(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	for _, check := range []struct{ path, want string }{
		{path, "Collection description"}, {path + "/$metadata", "Collection description"}, {path + "/$value", "data-C.Group.B"},
		{path + ".B", "Property description"}, {path + ".B/$metadata", "Property description"}, {path + ".B/$value", "data-C.Group.B"},
	} {
		got := api.request(t, "reader", http.MethodGet, check.path, nil, "")
		require.Equal(t, http.StatusOK, got.Status, string(got.Body))
		require.Contains(t, string(got.Body), check.want)
		tag := got.Header.Get("ETag")
		require.NotEmpty(t, tag)
		same := api.request(t, "reader", http.MethodGet, check.path, nil, tag)
		require.Equal(t, http.StatusNotModified, same.Status, string(same.Body))
		require.Empty(t, same.Body)
	}
	masked := api.request(t, "masked", http.MethodGet, path+"/$value", nil, "")
	require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
	require.JSONEq(t, `{"A":"data-C.Group.A"}`, string(masked.Body))
	require.Equal(t, http.StatusForbidden, api.request(t, "masked", http.MethodGet, path+"/$metadata", nil, "").Status)
	result := api.request(t, "reader", http.MethodPost, "/query/submodels", []byte(identifierQuery(t, "model:B", "model:A")), "")
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	var page common.APIIdentifierQueryResult
	require.NoError(t, json.Unmarshal(result.Body, &page))
	require.Equal(t, []string{"model:A", "model:B"}, page.Result)
	unknown := api.request(t, "reader", http.MethodPost, "/query/submodels", []byte(`{"$condition":{"$boolean":true}}`), "")
	require.Equal(t, http.StatusServiceUnavailable, unknown.Status, string(unknown.Body))
	serialization := api.request(t, "reader", http.MethodGet, "/serialization", nil, "")
	require.Equal(t, http.StatusForbidden, serialization.Status, string(serialization.Body))
	require.NotContains(t, string(serialization.Body), "data-C.Group")
	for _, check := range []struct{ method, path string }{
		{http.MethodGet, "/shells/" + common.EncodeString("urn:scope:test:aas") + path},
		{http.MethodGet, path + "/attachment"}, {http.MethodPost, "/upload"},
		{http.MethodPatch, path + ".B/$value"}, {http.MethodGet, "/security/rebac/audit"},
	} {
		got := api.request(t, "reader", check.method, check.path, nil, "")
		require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, got.Status, string(got.Body))
		require.NotContains(t, string(got.Body), "data-C.Group")
	}
}

func verifyEnvironmentReference(t *testing.T, api environmentReadClient, path string) {
	t.Helper()
	root := "/submodels/" + common.EncodeString(collectionIdentifier) + "/$reference"
	model := api.request(t, "reader", http.MethodGet, root, nil, "")
	require.Equal(t, http.StatusOK, model.Status, string(model.Body))
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:test:protected:collection"}]}`, string(model.Body))
	require.NotEmpty(t, model.Header.Get("ETag"))
	require.Equal(t, http.StatusNotModified, api.request(t, "reader", http.MethodGet, root, nil, model.Header.Get("ETag")).Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "ref", http.MethodGet, root, nil, "").Status)
	result := api.request(t, "ref", http.MethodGet, path+".B/$reference", nil, "")
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	require.JSONEq(t, `{"type":"ModelReference","keys":[{"type":"Submodel","value":"urn:test:protected:collection"},{"type":"SubmodelElementCollection","value":"C"},{"type":"SubmodelElementCollection","value":"Group"},{"type":"Property","value":"B"}]}`, string(result.Body))
	tag := result.Header.Get("ETag")
	require.NotEmpty(t, tag)
	fresh := api.request(t, "ref", http.MethodGet, path+".B/$reference", nil, tag)
	require.Equal(t, http.StatusNotModified, fresh.Status)
	require.Empty(t, fresh.Body)
	require.Equal(t, http.StatusForbidden, api.request(t, "ref", http.MethodGet, path+".B", nil, "").Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "ref", http.MethodGet, path+".B/$value", nil, "").Status)
}

func verifyEnvironmentRelationships(t *testing.T, f *scopeFixture, api, peer environmentReadClient, issuer, path string) {
	t.Helper()
	var id string
	require.NoError(t, readRow(t, f.db, dialect.From("public.submodel").Select("auth_uuid").Where(goqu.C("submodel_identifier").Eq(collectionIdentifier)), &id))
	g := rebac.Grant{ObjectKey: rebac.ResourceKey("submodel", id), ObjectType: "submodel", ObjectUUID: id, Relation: "viewer", SubjectType: "user",
		SubjectKey: rebac.UserKey(issuer, "grantee"), SubjectIssuer: issuer, SubjectName: "grantee", CreatedBy: "environment-test"}
	read := func() int { return api.request(t, "grantee", http.MethodGet, path+".B/$value", nil, "").Status }
	root := func() int {
		return api.request(t, "grantee", http.MethodGet, "/submodels/"+common.EncodeString(collectionIdentifier)+"/$reference", nil, "").Status
	}
	page := func() []string {
		result := api.request(t, "grantee", http.MethodPost, "/query/submodels", []byte(identifierQuery(t, collectionIdentifier, "model:A")), "")
		require.Equal(t, http.StatusOK, result.Status, string(result.Body))
		var page common.APIIdentifierQueryResult
		require.NoError(t, json.Unmarshal(result.Body, &page))
		return page.Result
	}
	require.True(t, insertGrant(t, f.service(t, f.beta, "beta"), g))
	require.Equal(t, http.StatusForbidden, root())
	require.Equal(t, http.StatusForbidden, read())
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, path+".B/$reference", nil, "").Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, path+"/$path", nil, "").Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, "/submodels/"+common.EncodeString(collectionIdentifier)+"/$metadata", nil, "").Status)
	require.Empty(t, page())
	owner := g
	owner.Relation, owner.SubjectName, owner.SubjectKey = "owner", "owner", rebac.UserKey(issuer, "owner")
	require.True(t, insertGrant(t, f.service(t, f.alpha, "alpha"), owner))
	setEnvironmentPeerGrants(t, peer, issuer, true)
	require.Equal(t, http.StatusOK, root())
	require.Equal(t, http.StatusOK, read())
	require.Equal(t, http.StatusOK, api.request(t, "grantee", http.MethodGet, path+".B/$reference", nil, "").Status)
	require.Equal(t, http.StatusOK, api.request(t, "grantee", http.MethodGet, path+"/$path", nil, "").Status)
	require.Equal(t, http.StatusOK, api.request(t, "grantee", http.MethodGet, "/submodels/"+common.EncodeString(collectionIdentifier)+"/$metadata", nil, "").Status)
	require.Equal(t, []string{collectionIdentifier}, page())
	require.Equal(t, http.StatusOK, peer.request(t, "grantee", http.MethodGet, path+".B/$value", nil, "").Status)
	setEnvironmentPeerGrants(t, peer, issuer, false)
	require.Equal(t, http.StatusForbidden, root())
	require.Equal(t, http.StatusForbidden, read())
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, path+".B/$reference", nil, "").Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, path+"/$path", nil, "").Status)
	require.Equal(t, http.StatusForbidden, api.request(t, "grantee", http.MethodGet, "/submodels/"+common.EncodeString(collectionIdentifier)+"/$metadata", nil, "").Status)
	require.Empty(t, page())
	require.Equal(t, http.StatusForbidden, peer.request(t, "grantee", http.MethodGet, path+".B/$value", nil, "").Status)
}

func setEnvironmentPeerGrants(t *testing.T, peer environmentReadClient, issuer string, viewer bool) {
	t.Helper()
	path := "/submodels/" + common.EncodeString(collectionIdentifier) + "/$access"
	status := peer.request(t, "owner", http.MethodGet, path, nil, "")
	require.Equal(t, http.StatusOK, status.Status, string(status.Body))
	tag := status.Header.Get("ETag")
	require.NotEmpty(t, tag)
	grants := []map[string]string{{"relation": "owner", "issuer": issuer, "subjectType": "user", "subject": "owner"}}
	if viewer {
		grants = append(grants, map[string]string{"relation": "viewer", "issuer": issuer, "subjectType": "user", "subject": "grantee"})
	}
	raw, err := json.Marshal(map[string]any{"grants": grants})
	require.NoError(t, err)
	result := testenv.DoHTTP(t, http.MethodPut, peer.base+path+"/grants", raw, map[string]string{
		"If-Match": tag, "Authorization": "Bearer " + peer.issue("owner", "environment-read", time.Now().Add(time.Hour))})
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
}

func verifyEnvironmentRoleAdmission(t *testing.T, f *scopeFixture, binary string, env []string) {
	t.Helper()
	for _, role := range []string{f.reader, f.protected} {
		db := f.service(t, role, "alpha")
		for _, table := range []string{"public.submodel", "public.submodel_element", "public.property_element", "public.submodel_element_payload", "public.aas", "public.async_job", "public.abac_policy_versions"} {
			var allowed bool
			rights := "SELECT,INSERT,UPDATE,REFERENCES"
			if table == "public.abac_policy_versions" {
				rights = "INSERT,UPDATE,REFERENCES"
			}
			require.NoError(t, readRow(t, db, dialect.Select(goqu.Func("has_any_column_privilege", table, rights)), &allowed))
			require.False(t, allowed, role+" "+table)
		}
	}
	for _, tc := range []struct{ setting, code string }{
		{"POSTGRES_DSN=" + policyProcessDSN(f, f.alpha), "AASENV-ENFORCEMENT-CONTROLLER"},
		{"ABAC_POLICY_SCOPE=beta", "DB-ENFORCEMENT"},
		{"RLS_PV_PROTECTED_READER_DSN=" + policyProcessDSN(f, f.alpha), "DB-ENFORCEMENT"},
		{"GENERAL_AAS_PRECONFIG_PATHS=/example/seed.json", "AASENV-ENFORCEMENT-PROFILE"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		cmd := exec.CommandContext(ctx, binary) // #nosec G204 -- Test-scoped binary built from this checkout.
		cmd.Env = append(append(os.Environ(), env...), tc.setting)
		output, err := cmd.CombinedOutput()
		cancel()
		require.Error(t, err, tc.setting)
		require.Contains(t, string(output), tc.code)
	}
}
