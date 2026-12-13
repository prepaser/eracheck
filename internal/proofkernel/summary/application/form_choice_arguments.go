package application

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type formArgumentShapesKey struct{ authority *graph.CFGAuthority }

// VerifyFormChoiceArguments authenticates the caller-provided set as well as its arguments.
func VerifyFormChoiceArguments(authority *graph.CFGAuthority, owner, statement string, targets []string) ([]string, bool) {
	bound, args, ok := VerifyFormChoiceSet(authority, owner, statement)
	if !ok || !slices.Equal(bound, targets) {
		return nil, false
	}
	return args, true
}

func formChoiceArguments(authority *graph.CFGAuthority, caller engine.SummaryFunction, statement string, targets []string) ([]string, bool) {
	owner, names, tokens := caller.Name, caller.NamePolicy, caller.SyntaxPolicy
	_, raw := cfg.CommandWithPolicy(statement, tokens)
	name := syntax.FormName(raw, tokens)
	if name == "" || !strings.HasPrefix(raw, name) {
		return nil, false
	}
	parts, ok := engine.CallSiteActualParts(raw[len(name):])
	if !ok {
		return nil, false
	}
	kinds := make([]value.ValueKind, len(parts))
	var shapes *source.VariableShapeIndex
	for i, part := range parts {
		part = syntax.TrimSpace(part, tokens)
		if part == "" {
			continue
		}
		ref, parsed := syntax.Parse(syntax.NewArena(), part, names, tokens)
		if !parsed {
			return nil, false
		}
		switch ref.Kind() {
		case syntax.Identifier:
			if shapes == nil {
				shapes, ok = formArgumentShapes(authority)
				if !ok {
					return nil, false
				}
			}
			shape, found := shapes.LookupAt(owner, ref.Symbol(), caller.CFG.FunctionIdentity)
			if !found || !shape.ValidFor(owner, ref.Symbol(), names.Revision(), tokens.Revision(), authority.Profile()) {
				return nil, false
			}
			switch {
			case shape.IsNumericScalar():
				kinds[i] = value.IntegerValue
			case shape.IsStringScalar():
				kinds[i] = value.StringValue
			default:
				return nil, false
			}
		case syntax.Integer, syntax.String, syntax.Unary:
			if ref.Kind() == syntax.String && !strings.HasPrefix(part, `"`) || ref.Kind() == syntax.Unary && (ref.Symbol() != "+" && ref.Symbol() != "-" || ref.Child(ref.Node().Left).Kind() != syntax.Integer) {
				return nil, false
			}
			v, status := syntax.EvaluateConstant(ref, nil, names)
			if status != syntax.ConstantKnown || v.Kind != value.IntegerValue && v.Kind != value.StringValue {
				return nil, false
			}
			kinds[i] = v.Kind
		default:
			return nil, false
		}
	}
	for _, target := range targets {
		function, _, known := engine.CurrentCallee(authority, target)
		signature, admitted := engine.SourceCallAdmissionSignature(authority, target)
		if !known || !admitted || signature.Method || len(parts) > len(signature.Kinds) {
			return nil, false
		}
		for i, kind := range signature.Kinds {
			if signature.Refs[i] {
				return nil, false
			}
			if i < len(kinds) && kinds[i] != value.UnknownValue {
				if kinds[i] != kind {
					return nil, false
				}
				continue
			}
			if !signature.Optional[i] || !formChoiceDefaultSafe(function.Header, i, kind, names, tokens) {
				return nil, false
			}
		}
	}
	if !authority.Valid() {
		return nil, false
	}
	return parts, true
}

func formArgumentShapes(authority *graph.CFGAuthority) (*source.VariableShapeIndex, bool) {
	key := formArgumentShapesKey{authority}
	cacheable := authority.Catalog().HasPrivateSnapshot()
	if cacheable {
		if cached, ok := authority.Context().LoadPrivateCache(key); ok {
			if shapes, ok := cached.(*source.VariableShapeIndex); ok {
				return shapes, true
			}
		}
	}
	shapes, ok := source.CompileVariableShapes(authority.Catalog().SourceIndex(), authority.Context().NamePolicy(), authority.SyntaxPolicy(), authority.Profile())
	if ok && cacheable {
		authority.Context().StorePrivateCache(key, shapes)
	}
	return shapes, ok
}

func formChoiceDefaultSafe(header string, position int, kind value.ValueKind, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	_, parameters, ok := syntax.SignatureHeader(header)
	if !ok {
		return false
	}
	parts, ok := syntax.SplitTopLevel(parameters)
	if !ok || position >= len(parts) {
		return false
	}
	_, rhs, op, assigned := syntax.AssignmentParts(parts[position], tokens)
	if !assigned {
		return true
	}
	if op != "=" {
		return false
	}
	ref, ok := syntax.Parse(syntax.NewArena(), rhs, names, tokens)
	if !ok {
		return false
	}
	v, status := syntax.EvaluateConstant(ref, nil, names)
	return status == syntax.ConstantKnown && v.Kind == kind
}
