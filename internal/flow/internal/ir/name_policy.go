package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func EventFunctionForRuntime(policy pkpolicy.NamePolicy, engine, name string) bool {
	if engine == "emuera-em" {
		return contracts.EventFunctionExact(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))
	}
	if engine == "common" {
		return contracts.EventFunctionExact(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))
	}
	value, ok := policy.Normalize(pkpolicy.NameLabels, name)
	if !ok {
		return false
	}
	if policy.Labels == pkpolicy.NameMatchExact {
		return contracts.EventFunctionExact(value)
	}
	return contracts.EventFunction(value)
}

func SystemFunctionForRuntime(policy pkpolicy.NamePolicy, engine, name string) bool {
	if engine == "emuera-em" {
		return contracts.SystemFunctionExact(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))
	}
	value, ok := policy.Normalize(pkpolicy.NameLabels, name)
	if !ok {
		return false
	}
	if policy.Labels == pkpolicy.NameMatchExact {
		return contracts.SystemFunctionExact(value)
	}
	return contracts.SystemFunction(value)
}

func StateName(policy pkpolicy.NamePolicy, namespace pkpolicy.NameNamespace, name string) string {
	if namespace == pkpolicy.NameVariables {
		if base, owner, qualified := storage.SplitQualifiedLocal(name); qualified {
			base, baseKnown := policy.Normalize(pkpolicy.NameVariables, base)
			owner, ownerKnown := policy.Normalize(pkpolicy.NameFunctions, owner)
			if !baseKnown || !ownerKnown {
				return ""
			}
			return base + "@" + owner
		}
	}
	if normalized, ok := policy.Normalize(namespace, name); ok {
		return normalized
	}
	if !policy.Configured {
		return Key(name)
	}
	return ""
}

func FunctionReferenceName(policy pkpolicy.NamePolicy, name string) string {
	builtinName := Key(name)
	if builtin, ok := LookupBuiltinSpec(builtinName); ok && builtin.Kind != 0 &&
		policy.Equal(pkpolicy.NameFunctions, name, builtinName) {
		return builtinName
	}
	return StateName(policy, pkpolicy.NameFunctions, name)
}

func BuiltinSpecForPolicy(policy pkpolicy.NamePolicy, name string) (contracts.BuiltinSpec, bool) {
	builtinName := Key(name)
	spec, ok := LookupBuiltinSpec(builtinName)
	if !ok || !policy.Equal(pkpolicy.NameFunctions, name, builtinName) {
		return contracts.BuiltinSpec{}, false
	}
	return spec, true
}

func DeclarationSyntaxPolicy(policy pkpolicy.NamePolicy) model.SyntaxPolicy {
	return model.SyntaxPolicy{
		AllowFullWidthSpace:  true,
		CaseSensitive:        policy.Variables == pkpolicy.NameMatchExact,
		CommandCaseSensitive: policy.Functions == pkpolicy.NameMatchExact,
	}
}
