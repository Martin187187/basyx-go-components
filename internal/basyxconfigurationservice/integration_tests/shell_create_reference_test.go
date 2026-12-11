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
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/types"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/rebac"
	"github.com/stretchr/testify/require"
)

type shellTargetAccess struct {
	grants []rebac.Grant
	links  []rebac.SubmodelLink
}

func snapshotShellTarget(t *testing.T, db *sql.DB, id string) shellTargetAccess {
	t.Helper()
	links, err := rebac.ListSubmodelLinks(t.Context(), db, id)
	require.NoError(t, err)
	return shellTargetAccess{grants: mustGrants(t, db, rebac.ResourceKey(rebac.TypeSubmodel, id)), links: links}
}

func createReference(kind string, keys ...map[string]string) map[string]any {
	return map[string]any{"type": kind, "keys": keys}
}

func referenceKey(kind, value string) map[string]string {
	return map[string]string{"type": kind, "value": value}
}

func shellFixtureApproval(t *testing.T, db *sql.DB, sm, shell string, grant bool) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	if grant {
		err = rebac.InsertSubmodelLink(t.Context(), tx, rebac.SubmodelLink{AASUUID: shell, SubmodelUUID: sm, ApprovedBy: "target-owner"})
	} else {
		_, err = rebac.DeleteSubmodelLinks(t.Context(), tx, rebac.LinkBetween(shell, sm))
	}
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}

func verifyStoredShellReferences(t *testing.T, f *scopeFixture, client environmentReadClient, suffix string) {
	t.Helper()
	id := "urn:shell:physical-refs:" + suffix
	existing, missing := "urn:model:stored:"+suffix, "urn:model:missing:"+suffix
	sm := types.NewSubmodel(existing)
	short := "Target"
	sm.SetIDShort(&short)
	storeMetadataFixture(t, f, sm)
	g := linkedResourceGrant(t, f, rebac.TypeSubmodel, existing, "https://owner.fixture", "target-owner")
	g.Relation = rebac.RelationOwner
	home, peer := f.service(t, f.alpha, "alpha"), f.service(t, f.beta, "beta")
	require.True(t, insertGrant(t, home, g))
	approved := types.NewAssetAdministrationShell(id+":earlier", types.NewAssetInformation(types.AssetKindInstance))
	approved.SetSubmodels([]types.IReference{types.NewReference(types.ReferenceTypesModelReference, []types.IKey{types.NewKey(types.KeyTypesSubmodel, existing)})})
	assetID := "urn:asset:earlier:" + suffix
	approved.AssetInformation().SetGlobalAssetID(&assetID)
	persistShellFixture(t, f, approved)
	earlier := shellCreateUUID(t, f, id+":earlier")
	shellFixtureApproval(t, home, g.ObjectUUID, earlier, true)
	beforeHome, beforePeer := snapshotShellTarget(t, home, g.ObjectUUID), snapshotShellTarget(t, peer, g.ObjectUUID)
	require.Len(t, beforeHome.grants, 1)
	require.Len(t, beforeHome.links, 1)
	first := createReference("ModelReference", referenceKey("Submodel", existing))
	withSemantic := createReference("ExternalReference", referenceKey("GlobalReference", "urn:prefix"), referenceKey("GlobalReference", missing))
	withSemantic["referredSemanticId"] = createReference("ExternalReference", referenceKey("GlobalReference", "urn:semantic"))
	refs := []any{first, withSemantic, first}
	created := postScopedShell(t, client, "shellAuthor", id, "Allowed", refs)
	require.Equal(t, http.StatusCreated, created.Status, string(created.Body))
	var body struct {
		Submodels json.RawMessage `json:"submodels"`
	}
	require.NoError(t, json.Unmarshal(created.Body, &body))
	raw, err := json.Marshal(refs)
	require.NoError(t, err)
	require.JSONEq(t, string(raw), string(body.Submodels))
	verifyPhysicalShellReferences(t, f, id, refs, existing, missing)
	verifyKeylessShellReferences(t, f, client, id)
	require.Equal(t, http.StatusConflict, postScopedShell(t, client, "shellAuthor", id, "Allowed", refs).Status)
	require.Equal(t, beforeHome, snapshotShellTarget(t, home, g.ObjectUUID))
	require.Equal(t, beforePeer, snapshotShellTarget(t, peer, g.ObjectUUID))
	verifyExplicitShellReferenceApproval(t, f, client, id, existing, g.ObjectUUID, home, peer)
}

func verifyKeylessShellReferences(t *testing.T, f *scopeFixture, client environmentReadClient, id string) {
	t.Helper()
	keyless := []any{map[string]any{"type": "ModelReference", "keys": []any{}}}
	occupied := postScopedShell(t, client, "shellAuthor", id, "Allowed", keyless)
	require.Equal(t, http.StatusConflict, occupied.Status, string(occupied.Body))
	fresh := postScopedShell(t, client, "shellAuthor", id+":keyless", "Allowed", keyless)
	require.Equal(t, http.StatusBadRequest, fresh.Status, string(fresh.Body))
	require.Contains(t, string(fresh.Body), "AASREPO-NEWAAS-CREATE-SUBMODELREFNOKEYS")
	require.Zero(t, shellCreateRowCount(t, f.db, id+":keyless"))
}

func shellCreateUUID(t *testing.T, f *scopeFixture, id string) string {
	t.Helper()
	var uid string
	require.NoError(t, readRow(t, f.db, dialect.From("aas").Select("auth_uuid").Where(goqu.C("aas_id").Eq(id)), &uid))
	return uid
}

func verifyPhysicalShellReferences(t *testing.T, f *scopeFixture, id string, refs []any, existing, missing string) {
	t.Helper()
	q := dialect.From(goqu.T("aas_submodel_reference").As("r")).
		Join(goqu.T("aas").As("a"), goqu.On(goqu.I("a.id").Eq(goqu.I("r.aas_id")))).
		Join(goqu.T("aas_submodel_reference_payload").As("p"), goqu.On(goqu.I("p.reference_id").Eq(goqu.I("r.id")))).
		Select(goqu.L("jsonb_agg(? ORDER BY ?)", goqu.I("p.parent_reference_payload"), goqu.I("r.position"))).Where(goqu.I("a.aas_id").Eq(id))
	var raw string
	require.NoError(t, readRow(t, f.db, q, &raw))
	want, err := json.Marshal(refs)
	require.NoError(t, err)
	require.JSONEq(t, string(want), raw)
	keys := dialect.From(goqu.T("aas_submodel_reference").As("r")).
		Join(goqu.T("aas").As("a"), goqu.On(goqu.I("a.id").Eq(goqu.I("r.aas_id")))).
		Join(goqu.T("aas_submodel_reference_key").As("k"), goqu.On(goqu.I("k.reference_id").Eq(goqu.I("r.id")))).
		Select(goqu.L("jsonb_agg(jsonb_build_array(?, ?, ?, ?) ORDER BY ?, ?)", goqu.I("r.position"), goqu.I("k.position"), goqu.I("k.type"), goqu.I("k.value"), goqu.I("r.position"), goqu.I("k.position"))).
		Where(goqu.I("a.aas_id").Eq(id), goqu.I("k.policy_aas_id").Eq(goqu.I("a.id")))
	require.NoError(t, readRow(t, f.db, keys, &raw))
	rows := [][]any{{0, 0, int(types.KeyTypesSubmodel), existing}, {1, 0, int(types.KeyTypesGlobalReference), "urn:prefix"}, {1, 1, int(types.KeyTypesGlobalReference), missing}, {2, 0, int(types.KeyTypesSubmodel), existing}}
	want, err = json.Marshal(rows)
	require.NoError(t, err)
	require.JSONEq(t, string(want), raw)
}

func verifyExplicitShellReferenceApproval(t *testing.T, f *scopeFixture, client environmentReadClient, owner, target, sm string, home, peer *sql.DB) {
	t.Helper()
	id := shellCreateUUID(t, f, owner)
	path := linkedReferencePath(owner, target)
	check := func(expected int) {
		t.Helper()
		resp := client.request(t, "shellAuthor", http.MethodGet, path, nil, "")
		require.Equal(t, expected, resp.Status, string(resp.Body))
	}
	check(http.StatusNotFound)
	shellFixtureApproval(t, peer, sm, id, true)
	check(http.StatusNotFound)
	shellFixtureApproval(t, home, sm, id, true)
	check(http.StatusOK)
	shellFixtureApproval(t, home, sm, id, false)
	check(http.StatusNotFound)
}
