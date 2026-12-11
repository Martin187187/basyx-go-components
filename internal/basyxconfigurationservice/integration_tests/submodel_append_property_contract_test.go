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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const propertyAppendRoute = "/submodels/*/submodel-elements"

func propertyAppendRules() []any {
	named := elementReadTestRule("propertyAuthor", propertyAppendRoute, "$sme#value")
	named["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	named["FORMULA"] = map[string]any{"$and": []any{named["FORMULA"], queryFieldEquals("$sme.Reading#value", "visible")}}
	sibling := elementReadTestRule("witnessAuthor", propertyAppendRoute)
	sibling["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	sibling["FORMULA"] = map[string]any{"$and": []any{sibling["FORMULA"], queryFieldEquals("$sme#value", "visible")}}
	writer := elementReadTestRule("unrestricted", propertyAppendRoute)
	writer["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	nested := elementReadTestRule("unrestricted", propertyAppendRoute+"/*", "$sme#value")
	nested["ACL"].(map[string]any)["RIGHTS"] = []string{"CREATE"}
	return []any{named, sibling, writer, nested,
		elementReadTestRule("propertyAuthor", "/submodels/*", "$sme#value"),
		elementReadTestRule("unrestricted", "/submodels/*")}
}

func TestProtectedSubmodelPropertyAppend(t *testing.T) {
	f, home, issuer, repo, environment, key := directCreateProcesses(t, "submodelrepositoryservice", propertyAppendRules())
	runSubmodelPropertyAppendContract(t, f, repo, environment, true)
	verifyScopedSubmodelPropertyAppend(t, f, home, issuer, repo, environment)
	verifyPropertyAppendRejectedTransaction(t, f, key, issuer)
}

func TestOrdinarySubmodelPropertyAppend(t *testing.T) {
	f := newFixture(t)
	issuer, issue := recorderTestIdentity(t)
	trust, err := json.Marshal([]common.OIDCProviderConfig{{Issuer: issuer, Audience: "environment-read"}})
	require.NoError(t, err)
	policy, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": propertyAppendRules()}})
	require.NoError(t, err)
	dir := t.TempDir()
	env := []string{"RLS_PV_ENABLED=false", "ABAC_ENABLED=true", "REBAC_ENABLED=false",
		"GENERAL_AASREGISTRYINTEGRATION=false", "ABAC_POLICY_SCOPE=property-append-test", "ABAC_POLICY_FILE_IMPORT=always",
		"ABAC_MODELPATH=" + privateFile(t, dir, "rules.json", policy),
		"OIDC_TRUSTLISTPATH=" + privateFile(t, dir, "trust.json", trust), "POSTGRES_DSN=" + f.url.String()}
	repo := environmentReadClient{base: startPolicyService(t, processBinary(t, "submodelrepositoryservice"), env), issue: issue}
	environment := environmentReadClient{base: startPolicyService(t, processBinary(t, "aasenvironmentservice"), env), issue: issue}
	runSubmodelPropertyAppendContract(t, f, repo, environment, false)
}

func propertyAppendPath(id string) string {
	return "/submodels/" + common.EncodeString(id) + "/submodel-elements"
}

func appendProperty(t *testing.T, client environmentReadClient, actor, id, body, match string) testenv.HTTPResult {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + client.issue(actor, "environment-read", time.Now().Add(time.Hour))}
	if match != "" {
		headers["If-Match"] = match
	}
	return testenv.DoHTTP(t, http.MethodPost, client.base+propertyAppendPath(id), []byte(body), headers)
}

func seedPropertyAppendParent(t *testing.T, f *scopeFixture, id, name, value string) {
	t.Helper()
	sm := types.NewSubmodel(id)
	if name != "" {
		property := types.NewProperty(types.DataTypeDefXSDString)
		property.SetIDShort(&name)
		property.SetValue(&value)
		sm.SetSubmodelElements([]types.ISubmodelElement{property})
	}
	storeMetadataFixture(t, f, sm)
}

func propertyAppendPositions(t *testing.T, f *scopeFixture, id string) map[string]int {
	t.Helper()
	owner := dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(id))
	q := dialect.From("submodel_element").Select(goqu.Func("jsonb_object_agg", goqu.C("id_short"), goqu.C("position"))).
		Where(goqu.C("submodel_id").In(owner), goqu.C("parent_sme_id").IsNull())
	var raw sql.NullString
	require.NoError(t, readRow(t, f.db, q, &raw))
	positions := map[string]int{}
	if raw.Valid {
		require.NoError(t, json.Unmarshal([]byte(raw.String), &positions))
	}
	return positions
}

func runSubmodelPropertyAppendContract(t *testing.T, f *scopeFixture, repo, environment environmentReadClient, protected bool) {
	t.Helper()
	for _, service := range []struct {
		name   string
		client environmentReadClient
	}{{"repo", repo}, {"environment", environment}} {
		t.Run(service.name, func(t *testing.T) {
			verifyPropertyAppendPolicy(t, f, service.client, "urn:fixture:property-append:"+service.name, protected)
			verifyNestedPropertyAppend(t, f, service.client, "urn:fixture:nested-property-append:"+service.name)
		})
	}
	verifyPropertyAppendConcurrency(t, f, repo, environment)
}

func verifyNestedPropertyAppend(t *testing.T, f *scopeFixture, api environmentReadClient, id string) {
	t.Helper()
	sm := types.NewSubmodel(id)
	collection := types.NewSubmodelElementCollection()
	list := types.NewSubmodelElementList(types.AASSubmodelElementsProperty)
	group, members := "Group", "Members"
	collection.SetIDShort(&group)
	list.SetIDShort(&members)
	stringDatatype := types.DataTypeDefXSDString
	list.SetValueTypeListElement(&stringDatatype)
	sm.SetSubmodelElements([]types.ISubmodelElement{collection, list})
	storeMetadataFixture(t, f, sm)

	keyed := `{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"sample"}`
	member := `{"modelType":"Property","valueType":"xs:string","value":"array"}`
	groupPath, membersPath := propertyAppendPath(id)+"/Group", propertyAppendPath(id)+"/Members"
	denied := api.request(t, "propertyAuthor", http.MethodPost, groupPath, []byte(keyed), "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
	created := api.request(t, "unrestricted", http.MethodPost, groupPath, []byte(keyed), "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.JSONEq(t, keyed, string(created.Body))

	duplicate := api.request(t, "unrestricted", http.MethodPost, groupPath, []byte(keyed), "")
	require.Equal(t, http.StatusConflict, duplicate.Status, string(duplicate.Body))
	missing := api.request(t, "unrestricted", http.MethodPost, propertyAppendPath(id)+"/Missing", []byte(keyed), "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))
	nonContainer := api.request(t, "unrestricted", http.MethodPost, groupPath+".Reading", []byte(keyed), "")
	require.Equal(t, http.StatusBadRequest, nonContainer.Status, string(nonContainer.Body))

	for position := range 2 {
		memberCreated := api.request(t, "unrestricted", http.MethodPost, membersPath, []byte(member), "")
		require.Equal(t, http.StatusCreated, memberCreated.Status, string(memberCreated.Body))
		require.JSONEq(t, member, string(memberCreated.Body))
		require.NotEmpty(t, memberCreated.Header.Get("Location"))
		location, err := url.Parse(memberCreated.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, membersPath+"["+strconv.Itoa(position)+"]", location.Path)
		point := api.request(t, "unrestricted", http.MethodGet, location.RequestURI(), nil, "")
		require.Equal(t, http.StatusOK, point.Status, string(point.Body))
		require.JSONEq(t, member, string(point.Body))
	}

	stored := api.request(t, "unrestricted", http.MethodGet, propertyAppendPath(id)+"/$value", nil, "")
	require.Equal(t, http.StatusOK, stored.Status, string(stored.Body))
	require.Contains(t, string(stored.Body), "sample")
	require.Equal(t, 2, strings.Count(string(stored.Body), "array"))
}

func verifyPropertyAppendPolicy(t *testing.T, f *scopeFixture, api environmentReadClient, id string, protected bool) {
	t.Helper()
	seedPropertyAppendParent(t, f, id, "Original", "unchanged")
	seedPropertyAppendParent(t, f, id+":hidden", "Reading", "hidden")
	allowedBody := `{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"visible"}`
	deniedBody := `{"modelType":"Property","idShort":"Reading","valueType":"xs:string","value":"blocked"}`
	deniedProposal := appendProperty(t, api, "propertyAuthor", id, deniedBody, "")
	deniedDuplicate := appendProperty(t, api, "propertyAuthor", id+":hidden", allowedBody, "")
	require.Equal(t, http.StatusForbidden, deniedProposal.Status, string(deniedProposal.Body))
	require.Equal(t, http.StatusForbidden, deniedDuplicate.Status, string(deniedDuplicate.Body))
	if protected {
		require.Equal(t, propertyAppendDenial(t, deniedProposal), propertyAppendDenial(t, deniedDuplicate))
	}
	require.Equal(t, map[string]int{"Original": 0}, propertyAppendPositions(t, f, id))
	require.Equal(t, map[string]int{"Reading": 0}, propertyAppendPositions(t, f, id+":hidden"))
	missing := appendProperty(t, api, "propertyAuthor", id+":absent", allowedBody, "")
	require.Equal(t, http.StatusNotFound, missing.Status, string(missing.Body))

	created := appendProperty(t, api, "propertyAuthor", id, allowedBody, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.JSONEq(t, allowedBody, string(created.Body))
	require.Equal(t, api.base+propertyAppendPath(id)+"/Reading", created.Header.Get("Location"))
	rev, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	require.Equal(t, conditional.ConcurrencyETag(conditional.Ref(conditional.KindSubmodel, id), rev), created.Header.Get("ETag"))
	duplicate := appendProperty(t, api, "propertyAuthor", id, deniedBody, "")
	require.Equal(t, http.StatusConflict, duplicate.Status, string(duplicate.Body))
	masked := api.request(t, "propertyAuthor", http.MethodGet, propertyAppendPath(id)+"/Reading", nil, "")
	require.Equal(t, http.StatusOK, masked.Status, string(masked.Body))
	require.JSONEq(t, `{"modelType":"Property","idShort":"Reading","valueType":"xs:string"}`, string(masked.Body))

	checkTypedPropertyAppend(t, f, api, id, created.Header.Get("ETag"), rev)
	witness := appendProperty(t, api, "witnessAuthor", id, `{"modelType":"Property","idShort":"Extra","valueType":"xs:string","value":"different"}`, "")
	require.Equal(t, http.StatusCreated, witness.Status, string(witness.Body))
	missingWitness := appendProperty(t, api, "witnessAuthor", id+":hidden",
		`{"modelType":"Property","idShort":"Extra","valueType":"xs:string","value":"different"}`, "")
	require.Equal(t, http.StatusForbidden, missingWitness.Status, string(missingWitness.Body))
}

func propertyAppendDenial(t *testing.T, result testenv.HTTPResult) string {
	t.Helper()
	var body struct {
		Messages []struct{ Text string }
	}
	require.NoError(t, json.Unmarshal(result.Body, &body))
	require.Len(t, body.Messages, 1)
	require.Contains(t, body.Messages[0].Text, "SMREPO-ADDSME-ABACDENIED")
	require.Empty(t, result.Header.Get("Location"))
	require.Empty(t, result.Header.Get("ETag"))
	return body.Messages[0].Text
}

func checkTypedPropertyAppend(t *testing.T, f *scopeFixture, api environmentReadClient, id, tag string, revision int64) {
	t.Helper()
	boolean := `{"modelType":"Property","idShort":"Switch","category":"VARIABLE","valueType":"xs:boolean","value":"1"}`
	stale := appendProperty(t, api, "unrestricted", id, boolean, `"old"`)
	require.Equal(t, http.StatusPreconditionFailed, stale.Status, string(stale.Body))
	same, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	require.Equal(t, revision, same)
	require.Equal(t, map[string]int{"Original": 0, "Reading": 1}, propertyAppendPositions(t, f, id))
	created := appendProperty(t, api, "unrestricted", id, boolean, tag)
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	require.JSONEq(t, boolean, string(created.Body))
	got := api.request(t, "unrestricted", http.MethodGet, propertyAppendPath(id)+"/Switch", nil, "")
	require.Equal(t, http.StatusOK, got.Status, string(got.Body))
	require.JSONEq(t, `{"modelType":"Property","idShort":"Switch","category":"VARIABLE","valueType":"xs:boolean","value":"true"}`, string(got.Body))
}

func verifyPropertyAppendConcurrency(t *testing.T, f *scopeFixture, repo, environment environmentReadClient) {
	t.Helper()
	const id = "urn:fixture:property-append:concurrent"
	seedPropertyAppendParent(t, f, id, "Original", "unchanged")
	names := []string{"First", "Second"}
	clients := []environmentReadClient{repo, environment}
	statuses := make([]int, len(clients))
	var group sync.WaitGroup
	for i, api := range clients {
		group.Go(func() {
			body := `{"modelType":"Property","idShort":"` + names[i] + `","valueType":"xs:string","value":""}`
			statuses[i] = appendProperty(t, api, "unrestricted", id, body, "").Status
		})
	}
	group.Wait()
	require.Equal(t, []int{http.StatusCreated, http.StatusCreated}, statuses)
	positions := propertyAppendPositions(t, f, id)
	require.Equal(t, 0, positions["Original"])
	require.ElementsMatch(t, []int{1, 2}, []int{positions["First"], positions["Second"]})
}

func verifyScopedSubmodelPropertyAppend(t *testing.T, f *scopeFixture, home *sql.DB, issuer string, repo, env environmentReadClient) {
	t.Helper()
	const id = "urn:fixture:property-append:scoped"
	seedPropertyAppendParent(t, f, id, "", "")
	other := f.service(t, f.beta, "beta")
	g := linkedResourceGrant(t, f, rebac.TypeSubmodel, id, issuer, "directEditor")
	g.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, other, g))
	left := `{"modelType":"Property","idShort":"First","valueType":"xs:string"}`
	right := `{"modelType":"Property","idShort":"Second","valueType":"xs:string","value":""}`
	require.Equal(t, http.StatusForbidden, appendProperty(t, repo, "directEditor", id, left, "").Status)
	require.Equal(t, http.StatusForbidden, appendProperty(t, env, "directEditor", id, right, "").Status)
	require.True(t, insertGrant(t, home, g))
	require.Equal(t, http.StatusCreated, appendProperty(t, repo, "directEditor", id, left, "").Status)
	require.Equal(t, http.StatusCreated, appendProperty(t, env, "directEditor", id, right, "").Status)
	verifyInheritedPropertyAppend(t, f, home, other, issuer, id, g.ObjectUUID, env)
}

func verifyInheritedPropertyAppend(t *testing.T, f *scopeFixture, home, other *sql.DB, issuer, id, sm string, api environmentReadClient) {
	t.Helper()
	const shell = "urn:fixture:property-append:shell"
	const body = `{"modelType":"Property","idShort":"Third","valueType":"xs:boolean","value":"false"}`
	ref := types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, id)})
	seedAppendShell(t, f, shell, "AppendShell", []types.IReference{ref})
	g := linkedResourceGrant(t, f, rebac.TypeAAS, shell, issuer, "shellEditor")
	g.Relation = rebac.RelationEditor
	require.True(t, insertGrant(t, home, g))
	shellFixtureApproval(t, other, sm, g.ObjectUUID, true)
	require.Equal(t, http.StatusForbidden, appendProperty(t, api, "shellEditor", id, body, "").Status)
	shellFixtureApproval(t, home, sm, g.ObjectUUID, true)
	created := appendProperty(t, api, "shellEditor", id, body, "")
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	shellFixtureApproval(t, home, sm, g.ObjectUUID, false)
	require.Equal(t, http.StatusForbidden, appendProperty(t, api, "shellEditor", id, body, "").Status)
	shellFixtureApproval(t, home, sm, g.ObjectUUID, true)
	owner := dialect.From("aas").Select("id").Where(goqu.C("aas_id").Eq(shell))
	query, args, err := dialect.Delete("aas_submodel_reference").Where(goqu.C("aas_id").In(owner)).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), query, args...)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, appendProperty(t, api, "shellEditor", id, body, "").Status)
}

func verifyPropertyAppendRejectedTransaction(t *testing.T, f *scopeFixture, key []byte, issuer string) {
	t.Helper()
	const id = "urn:fixture:property-append:rejected-validator"
	seedPropertyAppendParent(t, f, id, "Original", "unchanged")
	revision, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	db, err := sql.Open("pgx", policyProcessDSN(f, f.old))
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	raw := `{"modelType":"Property","idShort":"Rejected","valueType":"xs:string","value":"different"}`
	hash := sha256.Sum256([]byte(raw))
	bindReadTestEnvelope(t, tx, key, map[string]any{
		"method": http.MethodPost, "path": propertyAppendPath(id), "scope": "alpha",
		"identifier": id, "elementPath": "", "mutationHash": hex.EncodeToString(hash[:]), "subjectKeys": []string{},
		"claims":         map[string]string{"iss": issuer, "sub": "unrestricted"},
		"writeCondition": conditional.ExistingValidatorSet{Include: []string{"stale"}},
	})
	q, args, err := dialect.From(goqu.Func("basyx_enforcement.append_submodel_property", raw)).
		Select("previous_revision", "current_revision", "accepted").Prepared(true).ToSQL()
	require.NoError(t, err)
	var previous, current int64
	var accepted bool
	require.NoError(t, tx.QueryRowContext(t.Context(), q, args...).Scan(&previous, &current, &accepted))
	require.False(t, accepted)
	require.Equal(t, revision, previous)
	require.Equal(t, revision, current)
	require.NoError(t, tx.Commit())
	require.Equal(t, map[string]int{"Original": 0}, propertyAppendPositions(t, f, id))
	unchanged, exists := testenv.ResourceRevision(t, f.db, "submodel", id)
	require.True(t, exists)
	require.Equal(t, revision, unchanged)
}
