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
// Author: Jannik Fried ( Fraunhofer IESE )

package integration_tests

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/testenv"
	"github.com/stretchr/testify/require"
)

const (
	dppSecurityRealm      = "basyx"
	dppSecurityIssuerHost = "keycloak.localhost"
	dppElementReaderUser  = "elementreader"
	dppShippedPolicy      = "access-rules.json"
	dppMutationPolicy     = "mutation-policy.json"
)

func TestDPPSecurityWithDockerCompose(t *testing.T) {
	runDPPSecuritySuite(t, dppShippedPolicy, false)
}

func TestDPPMutationPolicyWithDockerCompose(t *testing.T) {
	runDPPSecuritySuite(t, dppMutationPolicy, false)
}

func runDPPSecuritySuite(t *testing.T, policyFile string, policyEnforcement bool) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping Docker Compose integration test in short mode")
	}
	requireDockerCompose(t)
	keycloakPort := reserveLocalPort(t)
	issuerURL := dppSecurityIssuerURL(keycloakPort)
	securityEnv := writeDPPSecurityEnvironment(t, issuerURL, policyFile)
	keycloakRealm := writeDPPSecurityKeycloakRealm(t)
	composeEnv := dppComposeEnvironment{
		keycloakPort:      keycloakPort,
		securityEnv:       securityEnv,
		keycloakRealm:     keycloakRealm,
		policyEnforcement: policyEnforcement,
	}
	projectName := "dpp-security-it-" + strings.ReplaceAll(time.Now().UTC().Format("20060102150405.000000000"), ".", "")
	composeFile := "docker-compose-security.yml"
	ctx, cancel := context.WithTimeout(context.TODO(), dppComposeTestTimeout)
	defer cancel()

	baseURL, databasePort := startDPPCompose(ctx, t, composeFile, projectName, composeEnv)
	waitForDPPAPI(t, ctx, baseURL)

	client := dppSecurityHTTPClient()
	tokenEndpoint := issuerURL + "/protocol/openid-connect/token"
	viewerToken := passwordGrantToken(t, client, tokenEndpoint, "usera", "pwd")
	restrictedViewerToken := passwordGrantToken(t, client, tokenEndpoint, "userb", "pwd")
	editorToken := passwordGrantToken(t, client, tokenEndpoint, "userx", "pwd")

	dppID := "https://www.example.org/dpp/security%2F" + strings.ReplaceAll(projectName, "-", "")
	productID := "https://www.example.org/products/security-" + strings.ReplaceAll(projectName, "-", "")
	encodedDPPID := encodedPathParam(dppID)
	document := lifecycleDPPDocument(dppID, productID, time.Now().UTC())

	doJSONAnyAuth(t, client, http.MethodGet, baseURL+"/v1/dpps/"+encodedDPPID, "", nil, http.StatusForbidden)
	doJSONAnyAuth(t, client, http.MethodGet, baseURL+"/v1/not-a-dpp-route", "", nil, http.StatusNotFound)
	doJSONAnyAuth(t, client, http.MethodPost, baseURL+"/v1/dpps", viewerToken, document, http.StatusForbidden)

	createBody := doJSONAuth(t, client, http.MethodPost, baseURL+"/v1/dpps", editorToken, document, http.StatusCreated)
	assertJSONPathEquals(t, createBody, "digitalProductPassportId", dppID)

	readBody := doJSONAuth(t, client, http.MethodGet, baseURL+"/v1/dpps/"+encodedDPPID, viewerToken, nil, http.StatusOK)
	assertJSONPathEquals(t, readBody, "digitalProductPassportId", dppID)

	doJSONAnyAuth(t, client, http.MethodPatch, baseURL+"/v1/dpps/"+encodedDPPID, viewerToken, map[string]any{
		lifecycleTechnicalDataSpec: map[string]any{
			"manufacturerName": "Denied GmbH",
		},
	}, http.StatusForbidden)
	unchanged := doJSONAuth(t, client, http.MethodGet, baseURL+"/v1/dpps/"+encodedDPPID, editorToken, nil, http.StatusOK)
	assertDPPSectionPathEquals(t, unchanged, lifecycleTechnicalDataSpec, "manufacturerName", "Acme GmbH")

	patchBody := doJSONAuth(t, client, http.MethodPatch, baseURL+"/v1/dpps/"+encodedDPPID, editorToken, map[string]any{
		lifecycleTechnicalDataSpec: map[string]any{
			"manufacturerName": "Secured Updated GmbH",
		},
	}, http.StatusOK)
	assertDPPSectionPathEquals(t, patchBody, lifecycleTechnicalDataSpec, "manufacturerName", "Secured Updated GmbH")
	if policyFile == dppMutationPolicy {
		assertRestrictedDPPPatch(t, client, baseURL+"/v1/dpps/"+encodedDPPID, restrictedViewerToken, editorToken)
	}
	assertDPPFileAuditAlias(t, databasePort, securityEnv)
	if policyEnforcement {
		assertDPPScopeMigrated(t, databasePort)
		assertDPPConcurrentPatch(t, client, baseURL, dppID, restrictedViewerToken, databasePort)
		assertDPPMutationKeepsMaskedSibling(t, client, baseURL+"/v1/dpps/"+encodedDPPID, restrictedViewerToken, editorToken)
	}

	energyClassPath := encodedPathParam(dppElementJSONPath(lifecycleTechnicalDataSpec, "energyClass"))
	elementBody := doJSONAnyAuth(t, client, http.MethodPatch, baseURL+"/v1/dpps/"+encodedDPPID+"/elements/"+energyClassPath, editorToken, "B", http.StatusOK)
	assertScalarEquals(t, elementBody, "B")
	assertDPPElementRouteGrantsOnlyElements(t, client, baseURL, tokenEndpoint, editorToken, dppID, energyClassPath)

	if policyFile == dppMutationPolicy {
		assertDPPWriteFormula(t, client, baseURL, tokenEndpoint, editorToken)
	}
	hiddenDPPID := assertSecuredDPPIDSearch(t, client, baseURL, editorToken, restrictedViewerToken)
	securityDB := openDPPDatabase(t, databasePort, "basyxDppSecurityIT")
	protectedTechnicalID := submodelIDBySemanticIDFromDatabase(t, securityDB, dppID, lifecycleTechnicalDataSpec)
	historicalDate := latestDPPHistoryTimestampInDatabase(t, securityDB, dppID)
	_ = securityDB.Close()
	doJSONAnyAuth(t, client, http.MethodGet, baseURL+"/v1/dpps/"+encodedPathParam(hiddenDPPID), restrictedViewerToken, nil, http.StatusNotFound)

	doJSONAnyAuth(t, client, http.MethodDelete, baseURL+"/v1/dpps/"+encodedDPPID, restrictedViewerToken, nil, http.StatusNoContent)
	securityDB = openDPPDatabase(t, databasePort, "basyxDppSecurityIT")
	assertSubmodelIdentifierExistsInDatabase(t, securityDB, protectedTechnicalID, true)
	_ = securityDB.Close()

	historicalURL := historyURL(baseURL, encodedDPPID, historicalDate, "compressed")
	doJSONAnyAuth(t, client, http.MethodGet, historicalURL, restrictedViewerToken, nil, http.StatusNotFound)
	historicalBody := doJSONAuth(t, client, http.MethodGet, historicalURL, viewerToken, nil, http.StatusOK)
	assertJSONPathEquals(t, historicalBody, "digitalProductPassportId", dppID)
	if policyEnforcement {
		doJSONAnyAuth(t, client, http.MethodGet, baseURL+"/security/abac/active-policy", viewerToken, nil, http.StatusNotFound)
		supersedeDPPPolicy(t, databasePort)
		doJSONAnyAuth(t, client, http.MethodGet, historicalURL, viewerToken, nil, http.StatusServiceUnavailable)
	}
}

func assertDPPFileAuditAlias(t *testing.T, port int, dir string) {
	t.Helper()
	// #nosec G304 -- the fixture creates the service's mounted policy directory.
	raw, err := os.ReadFile(filepath.Join(dir, "access-rules.json"))
	require.NoError(t, err)
	digest := sha256.Sum256(raw)
	db := openDPPDatabase(t, port, "basyxDppSecurityIT")
	defer func() { _ = db.Close() }()
	query, args, err := goqu.Dialect("postgres").From("submodel_history").Select("policy_id").Where(goqu.C("http_method").Eq(http.MethodPatch)).Distinct().Prepared(true).ToSQL()
	require.NoError(t, err)
	rows, err := db.QueryContext(t.Context(), query, args...)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		require.NoError(t, rows.Scan(&id))
		ids = append(ids, id)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, []string{hex.EncodeToString(digest[:])}, ids)
}

func supersedeDPPPolicy(t *testing.T, port int) {
	t.Helper()
	db := openDPPDatabase(t, port, "basyxDppSecurityIT")
	defer func() { _ = db.Close() }()
	q, args, err := goqu.Dialect("postgres").Update("abac_policy_versions").Set(goqu.Record{"status": "superseded", "superseded_at": goqu.Func("now")}).Where(goqu.C("service_scope").Eq("dppapiservice"), goqu.C("status").Eq("active")).Prepared(true).ToSQL()
	if err != nil {
		t.Fatal(err)
	}
	result, err := db.ExecContext(t.Context(), q, args...)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		t.Fatalf("superseded %d DPP policies: %v", changed, err)
	}
}

func assertRestrictedDPPPatch(t *testing.T, client *http.Client, passportURL, restrictedToken, editorToken string) {
	t.Helper()

	const facility = "facility-after-restricted-patch"
	headers := map[string]string{"Authorization": "Bearer " + restrictedToken}
	initial := testenv.DoHTTP(t, http.MethodGet, passportURL, nil, headers)
	require.Equal(t, http.StatusOK, initial.Status)
	priorTag := initial.Header.Get("ETag")
	require.Regexp(t, dppRepresentationETagPattern, priorTag)
	patched := testenv.DoHTTP(t, http.MethodPatch, passportURL, mustMarshal(t, map[string]any{"facilityId": facility}),
		map[string]string{"Authorization": headers["Authorization"], "If-Match": priorTag})
	require.Equal(t, http.StatusOK, patched.Status, string(patched.Body))
	var response map[string]any
	require.NoError(t, json.Unmarshal(patched.Body, &response))
	assertJSONPathEquals(t, response, "facilityId", facility)
	section, ok := response[lifecycleTechnicalDataSpec].(map[string]any)
	if !ok {
		t.Fatalf("technical data = %#v, want a visible section", response[lifecycleTechnicalDataSpec])
	}
	assertJSONFieldMissing(t, section, "energyClass")
	view := testenv.DoHTTP(t, http.MethodGet, passportURL, nil, headers)
	require.Equal(t, http.StatusOK, view.Status)
	require.JSONEq(t, string(patched.Body), string(view.Body))
	require.NotEqual(t, priorTag, view.Header.Get("ETag"))
	require.Regexp(t, `^"\d+-[0-9a-f]{16}"$`, patched.Header.Get("ETag"))
	require.Equal(t, dppValidator(patched.Header.Get("ETag")), dppValidator(view.Header.Get("ETag")))
	persisted := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	assertJSONPathEquals(t, persisted, "facilityId", facility)
	assertDPPSectionPathEquals(t, persisted, lifecycleTechnicalDataSpec, "energyClass", "A")
}

func assertDPPConcurrentPatch(t *testing.T, client *http.Client, baseURL, dppID, token string, databasePort int) {
	t.Helper()
	passportURL := baseURL + "/v1/dpps/" + encodedPathParam(dppID)
	before := doJSONAuth(t, client, http.MethodGet, passportURL, token, nil, http.StatusOK)
	db := openDPPDatabase(t, databasePort, "basyxDppSecurityIT")
	defer func() { _ = db.Close() }()
	tx := beginDeleteRevalidationTransaction(t, db)
	defer func() { _ = tx.Rollback() }()
	lockAASForDeleteRevalidation(t, tx, dppID)

	fields := []string{"facilityId", "economicOperatorId"}
	results := make([]testenv.HTTPResult, len(fields))
	var pending sync.WaitGroup
	for index, field := range fields {
		payload := mustMarshal(t, map[string]any{field: "updated-" + field})
		pending.Go(func() {
			results[index] = testenv.DoHTTP(t, http.MethodPatch, passportURL, payload, map[string]string{"Authorization": "Bearer " + token})
		})
	}
	testenv.WaitForLockWaiters(t, db, len(fields))
	require.NoError(t, tx.Commit())
	pending.Wait()
	accepted, conflicted := "", ""
	for index, result := range results {
		switch result.Status {
		case http.StatusOK:
			accepted = fields[index]
		case http.StatusConflict:
			conflicted = fields[index]
		default:
			t.Fatalf("concurrent PATCH status = %d, body = %s", result.Status, result.Body)
		}
	}
	require.NotEmpty(t, accepted)
	require.NotEmpty(t, conflicted)
	after := doJSONAuth(t, client, http.MethodGet, passportURL, token, nil, http.StatusOK)
	require.Equal(t, "updated-"+accepted, after[accepted])
	require.Equal(t, before[conflicted], after[conflicted])
	retried := doJSONAuth(t, client, http.MethodPatch, passportURL, token, map[string]any{conflicted: "updated-" + conflicted}, http.StatusOK)
	for _, field := range fields {
		require.Equal(t, "updated-"+field, retried[field])
	}
}

func assertDPPScopeMigrated(t *testing.T, port int) {
	t.Helper()

	db := openDPPDatabase(t, port, "basyxDppSecurityIT")
	defer func() { _ = db.Close() }()
	query, args, err := goqu.Dialect("postgres").From("basyxsystem").Select("enforcement_state").Prepared(true).ToSQL()
	if err != nil {
		t.Fatal(err)
	}
	var state string
	if err = db.QueryRowContext(t.Context(), query, args...).Scan(&state); err != nil {
		t.Fatalf("read database enforcement state: %v", err)
	}
	if state != "migrated" {
		t.Fatalf("database enforcement state = %q, want migrated", state)
	}
}

func assertDPPMutationKeepsMaskedSibling(t *testing.T, client *http.Client, passportURL, restrictedToken, editorToken string) {
	t.Helper()

	const manufacturer = "Visible manufacturer"
	updated := doJSONAuth(t, client, http.MethodPatch, passportURL, restrictedToken, map[string]any{
		lifecycleTechnicalDataSpec: map[string]any{"manufacturerName": manufacturer},
	}, http.StatusOK)
	assertDPPSectionPathEquals(t, updated, lifecycleTechnicalDataSpec, "manufacturerName", manufacturer)
	expected := doJSONAuth(t, client, http.MethodGet, passportURL, restrictedToken, nil, http.StatusOK)
	if !reflect.DeepEqual(updated, expected) {
		t.Fatalf("restricted PATCH response differs from the caller's current view")
	}
	full := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	assertDPPSectionPathEquals(t, full, lifecycleTechnicalDataSpec, "energyClass", "A")
	assertDPPSectionPathEquals(t, full, lifecycleTechnicalDataSpec, "manufacturerName", manufacturer)

	elementURL := passportURL + "/elements/" + encodedPathParam(dppElementJSONPath(lifecycleTechnicalDataSpec, "manufacturerName"))
	const replacement = "Element-level update"
	returned := doJSONAnyAuth(t, client, http.MethodPatch, elementURL, restrictedToken, replacement, http.StatusOK)
	assertScalarEquals(t, returned, replacement)
	full = doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	assertDPPSectionPathEquals(t, full, lifecycleTechnicalDataSpec, "manufacturerName", replacement)
	assertDPPSectionPathEquals(t, full, lifecycleTechnicalDataSpec, "energyClass", "A")
}

func assertDPPWriteFormula(t *testing.T, client *http.Client, baseURL, tokenEndpoint, editorToken string) {
	t.Helper()

	const product = "urn:test:product:writable"
	dppID := "urn:test:dpp:product-writer"
	passportURL := baseURL + "/v1/dpps/" + encodedPathParam(dppID)
	document := lifecycleDPPDocument(dppID, "urn:test:product:product-writer", time.Now().UTC())
	delete(document, lifecycleTechnicalDataSpec)
	delete(document, lifecycleCarbonFootprintSpec)
	delete(document, "contentSpecificationIds")
	doJSONAuth(t, client, http.MethodPost, baseURL+"/v1/dpps", editorToken, document, http.StatusCreated)
	writer := passwordGrantToken(t, client, tokenEndpoint, "productwriter", "pwd")

	unchanged := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	doJSONAnyAuth(t, client, http.MethodPatch, passportURL, writer, map[string]any{"uniqueProductIdentifier": product}, http.StatusNotFound)
	actual := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	if !reflect.DeepEqual(actual, unchanged) {
		t.Fatal("rejected update changed the original passport")
	}

	doJSONAuth(t, client, http.MethodPatch, passportURL, editorToken, map[string]any{"uniqueProductIdentifier": product}, http.StatusOK)
	doJSONAnyAuth(t, client, http.MethodGet, passportURL, writer, nil, http.StatusForbidden)
	before := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	// The legacy cross-resource compiler cannot apply the AAS product field while reading the linked metadata Submodel.
	doJSONAnyAuth(t, client, http.MethodPatch, passportURL, writer, map[string]any{"economicOperatorId": "new-operator"}, http.StatusInternalServerError)
	after := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	require.Equal(t, before, after)

	writeOnly := passwordGrantToken(t, client, tokenEndpoint, "writeonly", "pwd")
	doJSONAnyAuth(t, client, http.MethodGet, passportURL, writeOnly, nil, http.StatusForbidden)
	accepted := doJSONAuth(t, client, http.MethodPatch, passportURL, writeOnly, map[string]any{"economicOperatorId": "new-operator"}, http.StatusOK)
	assertJSONPathEquals(t, accepted, "economicOperatorId", "new-operator")
	persisted := doJSONAuth(t, client, http.MethodGet, passportURL, editorToken, nil, http.StatusOK)
	require.Equal(t, persisted, accepted)
}

func assertSecuredDPPIDSearch(
	t *testing.T,
	client *http.Client,
	baseURL string,
	editorToken string,
	restrictedViewerToken string,
) string {
	t.Helper()

	const (
		productID  = "https://www.example.org/products/security-search"
		visibleAID = "https://www.example.org/dpp/security-search-a"
		hiddenID   = "https://www.example.org/dpp/security-search-b"
		visibleCID = "https://www.example.org/dpp/security-search-c"
	)
	for _, dppID := range []string{visibleAID, hiddenID, visibleCID} {
		document := lifecycleDPPDocument(dppID, productID, time.Now().UTC())
		doJSONAuth(t, client, http.MethodPost, baseURL+"/v1/dpps", editorToken, document, http.StatusCreated)
	}

	searchURL := baseURL + "/v1/dppsByProductIds?limit=1"
	request := map[string]any{"productIds": []string{productID}}
	firstPage := doJSONAuth(t, client, http.MethodPost, searchURL, restrictedViewerToken, request, http.StatusOK)
	assertDPPIDSearchPage(t, firstPage, []string{visibleAID}, visibleAID)

	secondPage := doJSONAuth(
		t,
		client,
		http.MethodPost,
		searchURL+"&cursor="+url.QueryEscape(visibleAID),
		restrictedViewerToken,
		request,
		http.StatusOK,
	)
	assertDPPIDSearchPage(t, secondPage, []string{visibleCID}, "")
	doJSONAnyAuth(t, client, http.MethodDelete, baseURL+"/v1/dpps/"+encodedPathParam(visibleCID), editorToken, nil, http.StatusNoContent)
	visibleOwner := doJSONAuth(t, client, http.MethodGet, baseURL+"/v1/dppsByProductId/"+encodedPathParam(productID), restrictedViewerToken, nil, http.StatusOK)
	assertJSONPathEquals(t, visibleOwner, "digitalProductPassportId", visibleAID)
	return hiddenID
}

func assertDPPIDSearchPage(t *testing.T, body map[string]any, expectedItems []string, expectedCursor string) {
	t.Helper()

	rawItems, ok := body["items"].([]any)
	if !ok {
		t.Fatalf("items = %#v, want array", body["items"])
	}
	items := make([]string, 0, len(rawItems))
	for _, rawItem := range rawItems {
		item, itemOK := rawItem.(string)
		if !itemOK {
			t.Fatalf("item = %#v, want string", rawItem)
		}
		items = append(items, item)
	}
	if strings.Join(items, "\x00") != strings.Join(expectedItems, "\x00") {
		t.Fatalf("items = %#v, want %#v", items, expectedItems)
	}
	cursor, _ := body["cursor"].(string)
	if cursor != expectedCursor {
		t.Fatalf("cursor = %q, want %q", cursor, expectedCursor)
	}
}

// assertDPPElementRouteGrantsOnlyElements checks that a ROUTE for passport
// elements grants neither a whole passport nor a passport whose identifier
// contains "/elements/".
func assertDPPElementRouteGrantsOnlyElements(
	t *testing.T,
	client *http.Client,
	baseURL string,
	tokenEndpoint string,
	editorToken string,
	dppID string,
	encodedElementPath string,
) {
	t.Helper()

	elementReaderToken := passwordGrantToken(t, client, tokenEndpoint, dppElementReaderUser, "pwd")
	dppIDWithElementsSegment := dppID + "/elements/x"
	document := lifecycleDPPDocument(dppIDWithElementsSegment, dppIDWithElementsSegment+"/product", time.Now().UTC())
	doJSONAuth(t, client, http.MethodPost, baseURL+"/v1/dpps", editorToken, document, http.StatusCreated)

	passportURL := baseURL + "/v1/dpps/" + encodedPathParam(dppID)
	doJSONAnyAuth(t, client, http.MethodGet, passportURL+"/elements/"+encodedElementPath, elementReaderToken, nil, http.StatusOK)
	doJSONAnyAuth(t, client, http.MethodGet, passportURL, elementReaderToken, nil, http.StatusForbidden)
	doJSONAnyAuth(t, client, http.MethodGet, baseURL+"/v1/dpps/"+encodedPathParam(dppIDWithElementsSegment), elementReaderToken, nil, http.StatusForbidden)
}

// dppSecurityHTTPClient resolves the issuer host keycloak.localhost to the
// loopback interface, also on hosts whose resolver does not.
func dppSecurityHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(address)
				if err == nil && host == dppSecurityIssuerHost {
					address = net.JoinHostPort("127.0.0.1", port)
				}
				return dialer.DialContext(ctx, network, address)
			},
		},
	}
}

func dppSecurityIssuerURL(keycloakPort int) string {
	return fmt.Sprintf("http://%s:%d/realms/%s", dppSecurityIssuerHost, keycloakPort, dppSecurityRealm)
}

func writeDPPSecurityEnvironment(t *testing.T, issuerURL, policyFile string) string {
	t.Helper()

	directory, err := os.MkdirTemp(".", ".dpp-security-env-*")
	if err != nil {
		t.Fatalf("create DPP security env: %v", err)
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		_ = os.RemoveAll(directory)
		t.Fatalf("resolve DPP security env path: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(directory)
	})
	//nolint:gosec // Generated test fixtures must be readable by non-root Docker containers.
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatalf("chmod DPP security env: %v", err)
	}

	copyDPPSecurityAccessRules(t, directory, policyFile)
	writeDPPSecurityTrustlist(t, directory, issuerURL)
	return directory
}

func copyDPPSecurityAccessRules(t *testing.T, directory, policyFile string) {
	t.Helper()

	accessRules, err := os.ReadFile(filepath.Join("security_env", policyFile)) // #nosec G304 -- test callers name checked-in fixtures.
	if err != nil {
		t.Fatalf("read DPP access rules: %v", err)
	}
	//nolint:gosec // Generated test fixtures must be readable by non-root Docker containers.
	if err := os.WriteFile(filepath.Join(directory, "access-rules.json"), accessRules, 0o644); err != nil {
		t.Fatalf("write DPP access rules: %v", err)
	}
}

func writeDPPSecurityTrustlist(t *testing.T, directory string, issuerURL string) {
	t.Helper()

	trustlist := []map[string]any{{
		"issuer":   issuerURL,
		"audience": "",
		"scopes":   []string{"email", "profile"},
	}}
	data, err := json.MarshalIndent(trustlist, "", "  ")
	if err != nil {
		t.Fatalf("encode DPP trustlist: %v", err)
	}
	//nolint:gosec // Generated test fixtures must be readable by non-root Docker containers.
	if err := os.WriteFile(filepath.Join(directory, "trustlist.json"), data, 0o644); err != nil {
		t.Fatalf("write DPP trustlist: %v", err)
	}
}

func writeDPPSecurityKeycloakRealm(t *testing.T) string {
	t.Helper()

	directory, err := os.MkdirTemp(".", ".dpp-keycloak-realm-*")
	if err != nil {
		t.Fatalf("create DPP Keycloak realm dir: %v", err)
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		_ = os.RemoveAll(directory)
		t.Fatalf("resolve DPP Keycloak realm path: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(directory)
	})
	//nolint:gosec // Generated test fixtures must be readable by non-root Docker containers.
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatalf("chmod DPP Keycloak realm dir: %v", err)
	}

	realm, err := readDPPSecurityKeycloakRealm()
	if err != nil {
		t.Fatalf("read DPP Keycloak realm: %v", err)
	}
	realm["sslRequired"] = "none"
	addDPPRoleUser(realm, dppElementReaderUser)
	addDPPRoleUser(realm, "productwriter")
	addDPPRoleUser(realm, "writeonly")
	data, err := json.MarshalIndent(realm, "", "  ")
	if err != nil {
		t.Fatalf("encode DPP Keycloak realm: %v", err)
	}
	//nolint:gosec // Generated test fixtures must be readable by non-root Docker containers.
	if err := os.WriteFile(filepath.Join(directory, "basyx-realm.json"), data, 0o644); err != nil {
		t.Fatalf("write DPP Keycloak realm: %v", err)
	}
	return directory
}

func addDPPRoleUser(realm map[string]any, role string) {
	users, _ := realm["users"].([]any)
	realm["users"] = append(users, map[string]any{
		"username":      role,
		"email":         role + "@mail.com",
		"emailVerified": true,
		"firstName":     "DPP",
		"lastName":      role,
		"enabled":       true,
		"attributes":    map[string]any{"role": []string{role}},
		"credentials":   []map[string]any{{"type": "password", "value": "pwd", "temporary": false}},
		"realmRoles":    []string{"default-roles-basyx"},
	})
}

func readDPPSecurityKeycloakRealm() (map[string]any, error) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "BaSyxSecuredExample", "keycloak", "realm", "basyx-realm.json")) // #nosec G304 -- test fixture path is static.
	if err != nil {
		return nil, err
	}
	var realm map[string]any
	if err := json.Unmarshal(data, &realm); err != nil {
		return nil, err
	}
	return realm, nil
}

func passwordGrantToken(t *testing.T, client *http.Client, tokenEndpoint string, username string, password string) string {
	t.Helper()

	form := url.Values{}
	form.Set("client_id", "basyx-ui")
	form.Set("grant_type", "password")
	form.Set("username", username)
	form.Set("password", password)

	request, err := http.NewRequest(http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("create token request: %v", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := client.Do(request) //nolint:gosec
	if err != nil {
		t.Fatalf("request token for %s: %v", username, err)
	}
	defer func() {
		_ = response.Body.Close()
	}()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read token response for %s: %v", username, err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("token status for %s = %d, want %d, body = %s", username, response.StatusCode, http.StatusOK, body)
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode token response for %s: %v", username, err)
	}
	accessToken, ok := payload["access_token"].(string)
	if !ok || accessToken == "" {
		t.Fatalf("token response for %s did not contain access_token", username)
	}
	return accessToken
}

func doJSONAuth(t *testing.T, client *http.Client, method string, requestURL string, token string, body any, expectedStatus int) map[string]any {
	t.Helper()

	responseBody := doJSONAnyAuth(t, client, method, requestURL, token, body, expectedStatus)
	if responseBody == nil {
		return nil
	}
	object, ok := responseBody.(map[string]any)
	if !ok {
		t.Fatalf("%s %s response = %#v, want object", method, requestURL, responseBody)
	}
	return object
}

func doJSONAnyAuth(t *testing.T, client *http.Client, method string, requestURL string, token string, body any, expectedStatus int) any {
	t.Helper()

	payload, err := encodeBody(body)
	if err != nil {
		t.Fatalf("encode request body: %v", err)
	}
	request, err := http.NewRequest(method, requestURL, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create request %s %s: %v", method, requestURL, err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	response, err := client.Do(request) //nolint:gosec
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, requestURL, err)
	}
	defer func() {
		_ = response.Body.Close()
	}()

	responseBody := decodeOptionalJSONResponse(t, response, method, requestURL)
	if response.StatusCode != expectedStatus {
		t.Fatalf("%s %s status = %d, want %d, body = %#v", method, requestURL, response.StatusCode, expectedStatus, responseBody)
	}
	return responseBody
}

func decodeOptionalJSONResponse(t *testing.T, response *http.Response, method string, requestURL string) any {
	t.Helper()

	if response.StatusCode == http.StatusNoContent {
		return nil
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response for %s %s: %v", method, requestURL, err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	var responseBody any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&responseBody); err != nil {
		return string(data)
	}
	return responseBody
}
