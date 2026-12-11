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

package evidence

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/history"
)

// Finding describes a retained version correlated by immutable metadata and verified by exact provider version.
type Finding struct {
	Version string `json:"version,omitempty"`
	State   string `json:"state"`
}

// Reconcile inspects a journaled intent with read-only provider calls. Supply the terminal database
// receipt status (zero if unresolved) and the independently verified catalog version, if present.
func Reconcile(ctx context.Context, client history.S3VersionInventory, store *history.S3EvidenceStore, attempt, intent string, expected Expected, status int, catalogVersions ...string) ([]Finding, error) {
	if client == nil || store == nil || attempt == "" || intent == "" || expected.Size < 0 || expected.Size > 8<<20 {
		return nil, fmt.Errorf("RECORDER-RECONCILE-INPUT bounded durable intent required")
	}
	pages := s3.NewListObjectVersionsPaginator(client, &s3.ListObjectVersionsInput{Bucket: aws.String(expected.Bucket), Prefix: aws.String(expected.Key), MaxKeys: aws.Int32(128)})
	var out []Finding
	for n := 0; pages.HasMorePages(); n++ {
		if n >= 32 {
			return out, fmt.Errorf("RECORDER-RECONCILE-BUDGET provider version inventory exceeds the rehearsal limit")
		}
		page, err := pages.NextPage(ctx)
		if err != nil {
			return out, fmt.Errorf("RECORDER-RECONCILE-LIST: %w", err)
		}
		for _, obj := range page.Versions {
			if aws.ToString(obj.Key) != expected.Key {
				continue
			}
			ref := history.EvidenceReference{Provider: history.EvidenceProviderS3, Bucket: expected.Bucket, ObjectKey: expected.Key, VersionID: aws.ToString(obj.VersionId)}
			matches, err := verifyVersion(ctx, client, store, ref, attempt, intent, expected)
			if err != nil {
				return out, err
			}
			if matches {
				out = append(out, Finding{Version: ref.VersionID, State: classifyVersion(status, catalogVersions, ref.VersionID)})
			}
		}
	}
	return out, nil
}

func verifyVersion(ctx context.Context, client history.S3VersionInventory, store *history.S3EvidenceStore, ref history.EvidenceReference, attempt, intent string, expected Expected) (bool, error) {
	head, err := client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(ref.Bucket), Key: aws.String(ref.ObjectKey), VersionId: aws.String(ref.VersionID)})
	if err != nil {
		return false, fmt.Errorf("RECORDER-RECONCILE-HEAD: %w", err)
	}
	if head.Metadata[attemptTag] != attempt || head.Metadata[intentTag] != intent {
		return false, nil
	}
	if head.ContentLength == nil || *head.ContentLength != expected.Size {
		return false, fmt.Errorf("RECORDER-RECONCILE-SIZE retained payload differs")
	}
	if _, err = store.VerifyArtifact(ctx, ref, expected.SHA256); err != nil {
		return false, err
	}
	err = store.VerifyArtifactRetention(ctx, ref, history.EvidenceReceipt{RetentionMode: strings.ToUpper(expected.Retention), RetainUntil: &expected.Until, LegalHold: expected.Hold})
	return err == nil, err
}

func classifyVersion(status int, catalog []string, version string) string {
	switch {
	case status == 204 && slices.Contains(catalog, version):
		return "catalogued"
	case status == 204 || slices.Contains(catalog, version):
		return "catalogue-mismatch"
	case status >= 400 && status != 503:
		return "orphan-retained"
	default:
		return "unresolved"
	}
}
