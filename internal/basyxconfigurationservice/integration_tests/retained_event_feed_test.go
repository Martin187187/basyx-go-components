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
	"net/url"
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common/eventfeed"
	"github.com/stretchr/testify/require"
)

const archivedEventSubmodel = "urn:fixture:event:submodel"
const archivedEventShell = "urn:fixture:event:old-shell"
const archivedEventPublic = "urn:fixture:event:public"

func TestRetainedEventFeedUsesHistoricalOwnersThroughOrdinaryServices(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"aasrepositoryservice", "submodelrepositoryservice"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			hidden := seedRetainedEventFeed(t, f)
			issuer, issue := recorderTestIdentity(t)
			_, _, _, repository, environment, _ := startDirectCreateProcesses(t, f, name, retainedEventPolicy(t), issuer, issue,
				"BASYX_EVENTING_FEED_RETAINED_READ_ENABLED=true")
			checkRetainedEventMetadata(t, repository)
			checkRetainedEventMetadata(t, environment)
			checkRetainedEventPage(t, repository, hidden, name)
			checkRetainedEventPage(t, environment, hidden, "aasenvironmentservice")
			require.Equal(t, 3, rowCount(t, f.db, "feed_events"))
		})
	}
}

func retainedEventPolicy(t *testing.T) []byte {
	t.Helper()
	routes := []string{eventfeed.EventsPath, eventfeed.CapabilitiesPath, eventfeed.SchemaPath + "/*"}
	var rules []map[string]any
	for _, role := range []string{"feedComplete", "feedLimited"} {
		for _, route := range routes {
			rules = append(rules, elementReadTestRule(role, route))
		}
		rules = append(rules, elementReadTestRule(role, "/submodels/*"))
	}
	rules = append(rules, elementReadTestRule("feedComplete", "/shells/*"))
	encoded, err := json.Marshal(map[string]any{"AllAccessPermissionRules": map[string]any{"rules": rules}})
	require.NoError(t, err)
	return encoded
}

func seedRetainedEventFeed(t *testing.T, f *scopeFixture) string {
	t.Helper()
	cfg := eventfeed.DefaultConfig()
	feed := eventfeed.NewService(eventfeed.NewRepository(f.db, cfg.MaxAge), cfg)
	hidden, err := feed.Builder().AASCreated(archivedEventShell, "urn:fixture:event:asset", nil)
	require.NoError(t, err)
	child, err := feed.Builder().SubmodelCreated(archivedEventSubmodel, "", []string{"urn:fixture:event:asset"})
	require.NoError(t, err)
	child.AuthorizationAASIDs = []string{archivedEventShell}
	public, err := feed.Builder().SubmodelCreated(archivedEventPublic, "", nil)
	require.NoError(t, err)
	for _, event := range []eventfeed.FeedEvent{hidden, child, public} {
		require.NoError(t, feed.Write(t.Context(), event))
	}
	n, err := feed.RunPublishAssignment(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 3, n)
	return hidden.ID
}

func checkRetainedEventMetadata(t *testing.T, client environmentReadClient) {
	t.Helper()
	caps := client.request(t, "feedComplete", http.MethodGet, eventfeed.CapabilitiesPath, nil, "")
	require.Equal(t, http.StatusOK, caps.Status, string(caps.Body))
	require.Contains(t, string(caps.Body), `"inherited":true`)
	schema := client.request(t, "feedComplete", http.MethodGet,
		eventfeed.SchemaPath+"/metamodel-aasChangeEvent.v1.schema.json", nil, "")
	require.Equal(t, http.StatusOK, schema.Status, string(schema.Body))
	require.Equal(t, "application/schema+json", schema.Header.Get("Content-Type"))
	require.Equal(t, "private, max-age=3600", schema.Header.Get("Cache-Control"))
	denied := client.request(t, "feedOutsider", http.MethodGet, eventfeed.CapabilitiesPath, nil, "")
	require.Equal(t, http.StatusForbidden, denied.Status, string(denied.Body))
}

func checkRetainedEventPage(t *testing.T, client environmentReadClient, hidden, mount string) {
	t.Helper()
	read := func(actor string, query url.Values) eventfeed.FeedResponse {
		response := client.request(t, actor, http.MethodGet, eventfeed.EventsPath+"?"+query.Encode(), nil, "")
		require.Equal(t, http.StatusOK, response.Status, string(response.Body))
		var page eventfeed.FeedResponse
		require.NoError(t, json.Unmarshal(response.Body, &page))
		return page
	}
	limited := read("feedLimited", url.Values{"presentation": {"COMPACT"}, "limit": {"1"}})
	if mount == "aasrepositoryservice" {
		require.Empty(t, limited.Records)
	} else {
		require.Len(t, limited.Records, 1)
		require.Equal(t, archivedEventPublic, limited.Records[0].Subject)
	}
	require.Empty(t, limited.Cursor)
	full := read("feedComplete", url.Values{"limit": {"1"}})
	require.Len(t, full.Records, 1)
	switch mount {
	case "aasenvironmentservice":
		require.Equal(t, hidden, full.Records[0].ID)
		require.NotEmpty(t, full.Cursor)
		next := read("feedComplete", url.Values{"cursor": {full.Cursor}})
		require.Len(t, next.Records, 2)
		require.Equal(t, archivedEventSubmodel, next.Records[0].Subject)
	case "aasrepositoryservice":
		require.Equal(t, hidden, full.Records[0].ID)
		require.Empty(t, full.Cursor)
	case "submodelrepositoryservice":
		require.Equal(t, archivedEventPublic, full.Records[0].Subject)
		require.Empty(t, full.Cursor)
	}
	for _, id := range []string{hidden, "unpublished-test-id"} {
		response := client.request(t, "feedLimited", http.MethodGet,
			eventfeed.EventsPath+"?"+url.Values{"lastEventId": {id}}.Encode(), nil, "")
		require.Equal(t, http.StatusBadRequest, response.Status, string(response.Body))
		require.Contains(t, string(response.Body), "unknown lastEventId:")
	}
}
