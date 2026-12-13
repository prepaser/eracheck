package value

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func StateFactName(policy pkpolicy.NamePolicy, name string) string {
	if isReservedStateFact(name) {
		return name
	}
	name = model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
	if name == "" {
		return name
	}
	if isReservedStateFact(name) {
		return name
	}
	namespace := pkpolicy.NameVariables
	base := name
	for _, prefix := range []string{"$FUNC:", "$SUMMARY:", "$PUREFUNC:", "$DISABLED:", AbstractUserFunctionPrefix} {
		if strings.HasPrefix(name, prefix) {
			namespace, base = pkpolicy.NameFunctions, strings.TrimPrefix(name, prefix)
			normalized := flowir.StateName(policy, namespace, base)
			if normalized == base {
				return name
			}
			return prefix + normalized
		}
	}
	if location := storage.ParseFact(name); location.Array {
		normalized := flowir.StateName(policy, namespace, location.Base)
		if normalized == location.Base {
			return name
		}
		location.Base = normalized
		return location.String()
	}
	return flowir.StateName(policy, namespace, name)
}

func isReservedStateFact(name string) bool {
	for _, prefix := range []string{"$STATE:", "$RESOURCE:", "$CHARADATA:", "$EXISTFUNCTION:", "$EXISTFUNCTION_CI:", "$EXISTMETH:"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func StateFactNameWithOwner(policy pkpolicy.NamePolicy, name, owner string) string {
	normalized := StateFactName(policy, name)
	if owner == "" || normalized == "" {
		return normalized
	}
	if location := storage.ParseFact(normalized); location.Array {
		base := flowir.ScopedVariableNameWithOwner(policy, location.Base, owner)
		if base == "" {
			return ""
		}
		location.Base = base
		return location.String()
	}
	if strings.HasPrefix(normalized, "$") {
		return normalized
	}
	return flowir.ScopedVariableNameWithOwner(policy, normalized, owner)
}

func FunctionFactName(policy pkpolicy.NamePolicy, name string) string {
	value := StateFactName(policy, "$FUNC:"+name)
	if !strings.HasPrefix(value, "$FUNC:") {
		return ""
	}
	return strings.TrimPrefix(value, "$FUNC:")
}
