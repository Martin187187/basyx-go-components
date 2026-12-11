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
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// commitFault drops a COMMIT acknowledgement after a real recorder_finish call.
// Both directions otherwise forward ordinary PostgreSQL frames unmodified.
type commitFault struct {
	listener net.Listener
	target   string
	armed    atomic.Bool
	dropped  chan struct{}
}

func newCommitFault(t *testing.T, target string) *commitFault {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &commitFault{listener: ln, target: target, dropped: make(chan struct{})}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go p.forward(client)
		}
	}()
	return p
}

func (p *commitFault) forward(client net.Conn) {
	defer func() { _ = client.Close() }()
	db, err := net.DialTimeout("tcp", p.target, 2*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	start, err := readFrame(client)
	if err != nil {
		return
	}
	if _, err = db.Write(start); err != nil {
		return
	}
	var finished atomic.Bool
	go func() {
		defer func() { _ = client.Close(); _ = db.Close() }()
		copyPostgresFrames(client, db, func(kind byte, frame []byte) bool {
			if p.armed.Load() && (kind == 'P' || kind == 'Q') && bytes.Contains(frame, []byte("basyx_enforcement.recorder_finish")) {
				finished.Store(true)
			}
			return true
		})
	}()
	copyPostgresFrames(db, client, func(kind byte, frame []byte) bool {
		if kind == 'C' && bytes.Equal(frame[4:], []byte("COMMIT\x00")) && finished.Load() && p.armed.CompareAndSwap(true, false) {
			close(p.dropped)
			return false
		}
		return true
	})
}

func copyPostgresFrames(src, dest net.Conn, forward func(byte, []byte) bool) {
	var kind [1]byte
	for {
		if _, err := io.ReadFull(src, kind[:]); err != nil {
			return
		}
		frame, err := readFrame(src)
		if err != nil || !forward(kind[0], frame) {
			return
		}
		if _, err = dest.Write(kind[:]); err != nil {
			return
		}
		if _, err = dest.Write(frame); err != nil {
			return
		}
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size < 4 || size > 8<<20 {
		return nil, io.ErrUnexpectedEOF
	}
	body := make([]byte, size)
	copy(body, prefix[:])
	_, err := io.ReadFull(r, body[4:])
	return body, err
}
