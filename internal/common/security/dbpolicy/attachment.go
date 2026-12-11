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

package dbpolicy

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/doug-martin/goqu/v9"
	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/conditional"
	"github.com/eclipse-basyx/basyx-go-components/internal/common/security"
)

const attachmentChunkSize = 256 << 10

// Attachment is the authorized result of an addressed File download.
type Attachment struct {
	Disposition string
	Name        sql.NullString
	Value       sql.NullString
	ContentType sql.NullString
	Content     []byte
}

// ReadAttachment preserves a buffered HTTP response while reading from one signed database snapshot.
func (r *Reader) ReadAttachment(ctx context.Context, primary *sql.DB, identifier, elementPath string) (Attachment, error) {
	op, ok := auth.OperationFromContext(ctx)
	if !ok || !strings.HasSuffix(op.Path, "/attachment") {
		return Attachment{}, fmt.Errorf("DBPOLICY-ATTACHMENT-BIND verified attachment route required")
	}
	var attachment Attachment
	var revision sql.NullInt64
	err := r.ReadElement(ctx, primary, identifier, elementPath, "", func(tx *sql.Tx) error {
		var err error
		attachment, revision, err = readAttachmentChunks(ctx, tx)
		return err
	})
	if err == nil && revision.Valid {
		conditional.ObserveRevision(ctx, conditional.Ref(conditional.KindSubmodel, identifier), revision.Int64)
	}
	return attachment, err
}

func readAttachmentChunks(ctx context.Context, tx *sql.Tx) (Attachment, sql.NullInt64, error) {
	query, _, err := goqu.Dialect(common.Dialect).From(goqu.Func("basyx_enforcement.read_element_attachment", int64(0))).
		Select("disposition", "file_name", "file_value", "content_type", "submodel_revision", "chunk").Prepared(true).ToSQL()
	if err != nil {
		return Attachment{}, sql.NullInt64{}, fmt.Errorf("DBPOLICY-ATTACHMENT-BUILD: %w", err)
	}
	var attachment Attachment
	var revision sql.NullInt64
	for offset := int64(0); ; offset += attachmentChunkSize {
		var chunk []byte
		if err = tx.QueryRowContext(ctx, query, offset).Scan(&attachment.Disposition, &attachment.Name, &attachment.Value,
			&attachment.ContentType, &revision, &chunk); err != nil {
			return Attachment{}, sql.NullInt64{}, fmt.Errorf("DBPOLICY-ATTACHMENT-CHUNK: %w", err)
		}
		if attachment.Disposition != "download" {
			if offset != 0 {
				return Attachment{}, sql.NullInt64{}, fmt.Errorf("DBPOLICY-ATTACHMENT-CONSISTENCY attachment changed within the signed snapshot")
			}
			return attachment, sql.NullInt64{}, nil
		}
		attachment.Content = append(attachment.Content, chunk...)
		if len(chunk) < attachmentChunkSize {
			return attachment, revision, nil
		}
	}
}
