package graph

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func ConstantFormBuiltin(authority *CFGAuthority, names policy.NamePolicy, tokens policy.SyntaxPolicy, profile value.EngineProfile, raw string, args []int) (int, bool) {
	if !CanFoldFormBuiltin(authority, names, tokens, profile, raw, len(args)) {
		return 0, false
	}
	name, _ := names.Normalize(policy.NameFunctions, raw)
	return value.IntegerBuiltin(name, args)
}

func CanFoldFormBuiltin(authority *CFGAuthority, names policy.NamePolicy, tokens policy.SyntaxPolicy, profile value.EngineProfile, raw string, arity int) bool {
	name, ok := names.Normalize(policy.NameFunctions, raw)
	if !ok || authority == nil || authority.Profile() != profile {
		return false
	}
	present, known := authority.ResolveFor(names, name, tokens)
	if !known || present || authority.Catalog().BuiltinOverridden(name) {
		return false
	}
	return contracts.ConstantIntegerBuiltin(name, profile, arity)
}
