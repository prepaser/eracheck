package ir

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func IsQualifiedLocalName(name string) bool {
	_, _, ok := storage.SplitQualifiedLocal(name)
	return ok
}

func SplitQualifiedLocalName(name string) (string, string, bool) {
	return storage.SplitQualifiedName(name)
}

func ScopedVariableNameWithOwner(policy pkpolicy.NamePolicy, raw, owner string) string {
	if name, known := storage.ScopedName(policy, raw, owner); known {
		return name
	}
	if policy.Configured {
		return ""
	}
	base, qualifier, qualified := storage.SplitQualifiedLocal(raw)
	if !qualified {
		return StateName(policy, pkpolicy.NameVariables, raw)
	}
	base = StateName(policy, pkpolicy.NameVariables, base)
	if owner != "" && (qualifier == owner || policy.Equal(pkpolicy.NameFunctions, qualifier, owner)) {
		return base
	}
	qualifier = StateName(policy, pkpolicy.NameFunctions, qualifier)
	if base == "" || qualifier == "" {
		return ""
	}
	return base + "@" + qualifier
}
