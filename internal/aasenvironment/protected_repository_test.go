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

package aasenvironment

import (
	"testing"

	"github.com/eclipse-basyx/basyx-go-components/internal/common"
	"github.com/stretchr/testify/require"
)

func TestProtectedRegistrySyncStartupProfile(t *testing.T) {
	for _, c := range []struct {
		name, service, code       string
		writer, shells, submodels bool
	}{
		{name: "Environment reader", service: EnvironmentServiceName, shells: true, submodels: true},
		{name: "Environment writer", service: EnvironmentServiceName, writer: true},
		{name: "Environment Shell Registry", service: EnvironmentServiceName, writer: true, shells: true, code: "AASREPO-ENFORCEMENT-CREATESYNC"},
		{name: "Environment Submodel Registry", service: EnvironmentServiceName, writer: true, submodels: true, code: "AASENV-ENFORCEMENT-SUBMODELSYNC"},
		{name: "Shell Repository writer", service: ShellServiceName, writer: true},
		{name: "Shell Repository registry", service: ShellServiceName, writer: true, shells: true, code: "AASREPO-ENFORCEMENT-CREATESYNC"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := &common.Config{}
			cfg.General.AASRegistryIntegration = c.shells
			cfg.General.SubmodelRegistryIntegration = c.submodels
			err := validateProtectedRegistrySync(cfg, c.service, c.writer)
			if c.code != "" {
				require.ErrorContains(t, err, c.code)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
