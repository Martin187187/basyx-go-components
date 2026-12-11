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
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/descriptors"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/model"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

const globalDescriptorStockDirectory = "../../smregistry/security_tests/"

func TestStockGlobalDescriptorCollectionThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	policy, err := os.ReadFile(globalDescriptorStockDirectory + "security_env/access-rules.json")
	require.NoError(t, err)
	issuer, sign := testTokenIssuer(t)
	issue := func(subject, audience string, expiration time.Time) string {
		role, clearance := subject, 0
		switch subject {
		case "customer":
			role = "viewer"
		case "member":
			role, clearance = "viewer", 1
		case "admin":
			clearance = 10
		}
		return sign(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "role": role, "clear": clearance, "exp": expiration.Unix()})
	}
	fixture, local, _, registry, environment, _ := directCreateProcessesWithRawPolicy(t, "submodelregistryservice", policy, issuer, issue)
	stored := []string{
		seedStockGlobalDescriptorListEntry(t, fixture, "a"), seedStockGlobalDescriptorListEntry(t, fixture, "b"),
		seedStockGlobalDescriptorListEntry(t, fixture, "c"), seedStockGlobalDescriptorListEntry(t, fixture, "d"),
	}
	seedInlineGlobalDescriptor(t, fixture, "urn:fixture:global-list-embedded", "urn:fixture:global-list-shell")
	for _, api := range []environmentReadClient{registry, environment} {
		checkStockGlobalDescriptorCollection(t, api, stored)
	}

	var resource string
	descriptor := dialect.From("descriptor").Select(goqu.I("descriptor.auth_uuid")).
		Join(goqu.T("submodel_descriptor"), goqu.On(goqu.I("descriptor.id").Eq(goqu.I("submodel_descriptor.descriptor_id")))).
		Where(goqu.I("submodel_descriptor.id").Eq(stored[2]), goqu.I("submodel_descriptor.aas_descriptor_id").IsNull())
	require.NoError(t, readRow(t, fixture.db, descriptor, &resource))
	edge := grant(rebac.ResourceKey(rebac.TypeSubmodelDescriptor, resource))
	edge.SubjectIssuer, edge.SubjectName, edge.Relation = issuer, "scopedDescriptor", "viewer"
	edge.SubjectKey = rebac.UserKey(issuer, edge.SubjectName)
	require.True(t, insertGrant(t, fixture.service(t, fixture.beta, "beta"), edge))
	for _, api := range []environmentReadClient{registry, environment} {
		assertStockGlobalDescriptorCollection(t, api, edge.SubjectName, "", stored[:1], "")
	}
	require.True(t, insertGrant(t, local, edge))
	for _, api := range []environmentReadClient{registry, environment} {
		assertStockGlobalDescriptorCollection(t, api, edge.SubjectName, "", []string{stored[0], stored[2]}, "")
	}
}

func seedStockGlobalDescriptorListEntry(t *testing.T, fixture *scopeFixture, name string) string {
	t.Helper()
	raw, err := os.ReadFile(globalDescriptorStockDirectory + "postBody/simple_smd_" + name + ".json") // #nosec G304 -- fixed fixture names supplied by the test.
	require.NoError(t, err)
	var descriptor model.SubmodelDescriptor
	require.NoError(t, json.Unmarshal(raw, &descriptor))
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	tx, err := fixture.db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = descriptors.InsertSubmodelDescriptorTx(ctx, tx, descriptor)
	require.NoError(t, err)
	require.NoError(t, common.CommitTransaction(tx))
	return descriptor.Id
}

func checkStockGlobalDescriptorCollection(t *testing.T, api environmentReadClient, ids []string) {
	t.Helper()
	assertStockGlobalDescriptorCollection(t, api, "admin", "", ids, "")
	assertStockGlobalDescriptorCollection(t, api, "customer", "?limit=1", ids[:1], ids[1])
	assertStockGlobalDescriptorCollection(t, api, "customer", "?cursor="+common.EncodeString(ids[1]), ids[1:2], "")
	assertStockGlobalDescriptorCollection(t, api, "member", "", ids, "")
	for _, anchor := range []string{ids[2], "urn:fixture:no-global-descriptor"} {
		assertStockGlobalDescriptorCollection(t, api, "customer", "?cursor="+common.EncodeString(anchor), []string{}, "")
	}
}

func assertStockGlobalDescriptorCollection(t *testing.T, api environmentReadClient, actor, query string, ids []string, next string) {
	t.Helper()
	result := api.request(t, actor, http.MethodGet, globalDescriptorCollection+query, nil, "")
	require.Equal(t, http.StatusOK, result.Status, string(result.Body))
	require.Empty(t, result.Header.Get("ETag"))
	assertShellDescriptorPage(t, result.Body, ids, next)
}
