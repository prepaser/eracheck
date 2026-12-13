package expr

import (
	"strconv"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// ReadOnlyFormalTarget identifies a formal slot; callers authenticate its scope.
func ReadOnlyFormalTarget(ref syntax.Ref, names policy.NamePolicy) (string, bool) {
	if !ref.Valid() {
		return "", false
	}
	node := ref.Node()
	base, ok := names.Normalize(policy.NameVariables, ref.Symbol())
	if !ok || node.Kind != syntax.Identifier && node.Kind != syntax.Array {
		return "", false
	}
	if base != "ARG" && base != "ARGS" && base != "LOCAL" && base != "LOCALS" {
		return "", false
	}
	contract, ok := contracts.SystemVariable(base)
	if !ok || contract.Storage != contracts.VariableLocal || !contract.Writable || contract.Rank != 1 {
		return "", false
	}
	if node.Kind == syntax.Identifier {
		return base + ":0", true
	}
	if node.Count != 1 {
		return "", false
	}
	index := ref.Arg(0).Node()
	if index.Kind != syntax.Integer || index.Value < 0 {
		return "", false
	}
	return base + ":" + strconv.Itoa(index.Value), true
}
