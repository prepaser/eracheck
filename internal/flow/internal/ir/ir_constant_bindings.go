package ir

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func NewConstantCallBindings(
	functions map[string]Function,
	engine string,
	policy pkpolicy.NamePolicy,
	complete bool,
	custom map[string]bool,
) *ConstantCallBindings {
	bindings := make(map[string]FunctionBinding, len(functions))
	for name, function := range functions {
		if normalized, ok := policy.Normalize(pkpolicy.NameFunctions, name); ok {
			bindings[normalized] = FunctionBinding{
				Expression: function.Expression, StringReturn: function.StringReturn,
				Definite: function.Definite, Ambiguous: function.Ambiguous, Duplicate: function.Duplicate,
			}
		}
	}
	customNames := make(map[string]bool, len(custom))
	for name, enabled := range custom {
		if !enabled {
			continue
		}
		normalized, ok := policy.Normalize(pkpolicy.NameFunctions, name)
		if !ok {
			normalized = Key(name)
		}
		customNames[normalized] = true
	}
	return &ConstantCallBindings{
		Functions: bindings, Custom: customNames, Engine: engine, Complete: complete, Policy: policy,
	}
}

func BindConstantArena(arena *Arena, bindings *ConstantCallBindings) {
	if arena == nil || bindings == nil {
		return
	}
	arena.ConstantBindings = bindings
	arena.NamePolicy = bindings.Policy
}
