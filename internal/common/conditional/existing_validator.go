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

package conditional

import (
	"context"
	"errors"
)

// ExistingValidatorSet describes which locked, existing resources satisfy the request's
// original conditions. A nil Include accepts all validators except Exclude.
type ExistingValidatorSet struct {
	Include []string `json:"include"`
	Exclude []string `json:"exclude"`
}

// WriteValidatorSet returns the parsed validator constraint used by a signed database write.
func WriteValidatorSet(ctx context.Context) *ExistingValidatorSet {
	state := stateFromContext(ctx)
	if !state.evaluatesWrites() {
		return nil
	}
	return state.conds.existingValidators(state.requireIfMatch)
}

// WriteValidatorSetForMissingAddress computes conditions for a missing leaf of an existing resource.
func WriteValidatorSetForMissingAddress(ctx context.Context) *ExistingValidatorSet {
	state := stateFromContext(ctx)
	if !state.evaluatesWrites() {
		return nil
	}
	conditions := state.conds
	if conditions.ifMatch.any {
		return &ExistingValidatorSet{Include: []string{}}
	}
	required := state.requireIfMatch
	if conditions.ifNoneMatch.any {
		conditions.ifNoneMatch = condition{}
		required = false
	}
	return conditions.existingValidators(required)
}

func (c conditions) existingValidators(required bool) *ExistingValidatorSet {
	set := &ExistingValidatorSet{}
	if c.ifNoneMatch.any || (required && !c.ifMatch.present) {
		set.Include = []string{}
		return set
	}
	if c.ifMatch.present && !c.ifMatch.any {
		set.Include = c.ifMatch.validatorPrefixes(true)
	}
	set.Exclude = c.ifNoneMatch.validatorPrefixes(false)
	return set
}

func (c condition) validatorPrefixes(strong bool) []string {
	values := make([]string, 0, len(c.tags))
	for _, tag := range c.tags {
		if !strong || !tag.weak {
			values = append(values, validatorPrefix(tag.opaque))
		}
	}
	return values
}

// RejectedExistingWrite reports the original HTTP failure after PostgreSQL declines
// a signed write against its locked validator without allocating a new revision.
func RejectedExistingWrite(ctx context.Context, validator string) error {
	state := stateFromContext(ctx)
	if err := evaluateProtectedWrite(state, true, validator); err != nil {
		return err
	}
	return errors.New("COMMON-CONDREQ-VALIDATORINCONSISTENT database and request conditions disagree")
}
