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
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/FriedJannik/aas-go-sdk/jsonization"
	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/abacpolicy"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security/dbpolicy"
	sm "github.com/eclipse-basyx/basyx-go-components/internal/submodelrepository/persistence"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestRecorderAttestedSnapshotMatchesCompleteSDKState(t *testing.T) {
	f := newMigrationFixture(t, true)
	key := f.installSigningKey(t, f.protected)
	scopes := f.split()
	scopes[0].Recorders = []string{f.protected}
	require.NoError(t, f.migrate(t, scopes...))
	writer := f.service(t, f.alpha, "alpha")
	publisher, err := abacpolicy.NewRepository(writer, "alpha", chi.NewRouter(), "")
	require.NoError(t, err)
	_, err = publisher.ImportPolicyAndActivate(t.Context(), []byte(protectedMutationPolicy), "recorder-test")
	require.NoError(t, err)
	seedProtectedMutation(t, f.db)
	var smid int64
	require.NoError(t, readRow(t, f.db, dialect.From("submodel").Select("id").Where(goqu.C("submodel_identifier").Eq(protectedMutationSM)), &smid))
	q, args, err := dialect.Insert("submodel_payload").Rows(goqu.Record{"submodel_id": smid}).Prepared(true).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	root := f.service(t, f.protected, "alpha")
	cfg := &common.Config{PolicyEnforcementEnabled: true, ABAC: common.ABACConfig{PolicyScope: "alpha"}}
	pg := f.url
	pg.User = url.UserPassword(f.protected, "scope-integration")
	t.Setenv("RLS_PV_RECORDER_DSN", pg.String())
	secret := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(secret, []byte(hex.EncodeToString(key)), 0600))
	t.Setenv("RLS_PV_RECORDER_BINDING_KEY_FILE", secret)
	recorder, err := dbpolicy.OpenRecorder(t.Context(), cfg, "test")
	require.NoError(t, err)
	require.NoError(t, recorder.Close())
	for _, table := range []string{"public.submodel", "public.property_element", "public.submodel_history", "basyx_enforcement.recorder_receipt", "public.abac_policy_rules"} {
		var n int
		require.Error(t, readRow(t, root, dialect.From(table).Select(goqu.COUNT("*")), &n), table)
	}
	for _, name := range []string{"protected_reader_safe", "protected_writer_safe"} {
		var allowed bool
		require.NoError(t, readRow(t, root, dialect.Select(goqu.Func("basyx_enforcement."+name, "alpha")), &allowed))
		require.False(t, allowed)
	}
	var permission bool
	for _, op := range []string{"read_element(text,text,boolean)", "create_submodel(text)", "query_submodel_ids()", "recorder_pending()", "recorder_scope()"} {
		require.NoError(t, readRow(t, root, dialect.Select(goqu.Func("has_function_privilege", "basyx_enforcement."+op, "EXECUTE")), &permission))
		require.False(t, permission, op)
	}

	backend, err := sm.NewSubmodelDatabaseFromPools(writer, writer, nil, "off")
	require.NoError(t, err)
	ctx := common.ContextWithConfig(t.Context(), &common.Config{})
	model, err := backend.GetSubmodelByID(ctx, protectedMutationSM, "deep", false, true)
	require.NoError(t, err)
	want, err := jsonization.ToJsonable(model)
	require.NoError(t, err)
	snapshot := dialect.Select(goqu.Func("basyx_enforcement.recorder_snapshot"))
	var raw []byte
	require.ErrorContains(t, readRow(t, root, snapshot, &raw), "REQUEST")
	digest := sha256.Sum256([]byte(`"next"`))
	envelope := map[string]any{"method": "PATCH", "scope": "alpha", "path": "/submodels/" + common.EncodeString(protectedMutationSM) + "/submodel-elements/Reading/$value",
		"identifier": protectedMutationSM, "elementPath": "Reading", "attemptID": uuid.NewString(), "intentHash": hex.EncodeToString(digest[:]), "mutationHash": hex.EncodeToString(digest[:]),
		"subjectKeys": []string{}, "claims": map[string]string{"sub": "writer"}}
	begin := func() *sql.Tx {
		tx, err := root.BeginTx(t.Context(), nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		bindReadTestEnvelope(t, tx, key, envelope)
		return tx
	}
	query := func(tx *sql.Tx, ds *goqu.SelectDataset, dest ...any) error {
		q, args, err := ds.Prepared(true).ToSQL()
		require.NoError(t, err)
		return tx.QueryRowContext(t.Context(), q, args...).Scan(dest...)
	}
	var lease string
	reserve := func() {
		envelope["attemptID"] = uuid.NewString()
		tx := begin()
		require.NoError(t, query(tx, dialect.From(goqu.Func("basyx_enforcement.recorder_attempt", true)).Select("lease"), &lease))
		require.NoError(t, tx.Commit())
	}
	reserve()
	unclaimed := begin()
	require.ErrorContains(t, query(unclaimed, snapshot, &raw), "PENDING")
	require.NoError(t, unclaimed.Rollback())
	claim := func() *sql.Tx {
		tx := begin()
		var ignored any
		require.NoError(t, query(tx, dialect.Select(goqu.Func("basyx_enforcement.recorder_claim", goqu.Cast(goqu.V(lease), "uuid"))), &ignored))
		return tx
	}
	tx := claim()
	require.NoError(t, query(tx, snapshot, &raw))
	expected, err := json.Marshal(want)
	require.NoError(t, err)
	require.JSONEq(t, string(expected), string(raw))
	var previous, current int64
	require.NoError(t, query(tx, dialect.From(goqu.Func("basyx_enforcement.patch_property_scalar_value", protectedMutationSM, "Reading", `"next"`)).Select("previous_revision", "current_revision"), &previous, &current))
	require.NoError(t, query(tx, snapshot, &raw))
	var after map[string]any
	require.NoError(t, json.Unmarshal(raw, &after))
	elements := after["submodelElements"].([]any)
	require.Equal(t, "next", elements[0].(map[string]any)["value"])
	require.Equal(t, "Sibling", elements[1].(map[string]any)["idShort"])
	require.NoError(t, tx.Rollback())
	envelope["claims"] = map[string]string{"sub": "unrelated"}
	altered := begin()
	var ignored any
	require.ErrorContains(t, query(altered, dialect.Select(goqu.Func("basyx_enforcement.recorder_claim", goqu.Cast(goqu.V(lease), "uuid"))), &ignored), "RECORDER-CLAIM")
	require.NoError(t, altered.Rollback())
	reserve()
	denied := claim()
	require.ErrorContains(t, query(denied, snapshot, &raw), "RECORDER-UPDATE")
	require.NoError(t, denied.Rollback())
	envelope["claims"] = map[string]string{"sub": "writer"}
	resize := func(length int) {
		sub := dialect.From("submodel_element").Select("id").Where(goqu.C("submodel_id").Eq(smid), goqu.C("idshort_path").Eq("Sibling"))
		q, args, err := dialect.Update("property_element").Set(goqu.Record{"value_text": goqu.Func("repeat", "x", length)}).Where(goqu.C("id").In(sub)).Prepared(true).ToSQL()
		require.NoError(t, err)
		_, err = f.db.ExecContext(t.Context(), q, args...)
		require.NoError(t, err)
	}
	resize(8 * 1024 * 1024)
	reserve()
	oversized := claim()
	require.ErrorContains(t, query(oversized, snapshot, &raw), "RECORDER-SIZE")
	require.NoError(t, oversized.Rollback())
	resize(4)
	q, args, err = dialect.Insert("submodel_element").Rows(goqu.Record{"submodel_id": smid, "idshort_path": "Collection", "id_short": "Collection", "model_type": 10}).ToSQL()
	require.NoError(t, err)
	_, err = f.db.ExecContext(t.Context(), q, args...)
	require.NoError(t, err)
	envelope["claims"] = map[string]string{"sub": "writer"}
	reserve()
	incomplete := claim()
	require.ErrorContains(t, query(incomplete, snapshot, &raw), "RECORDER-ELEMENT")
	require.NoError(t, incomplete.Rollback())
}
