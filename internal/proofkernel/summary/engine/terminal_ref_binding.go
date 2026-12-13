package engine

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (e *terminalRefEvaluator) bindingStorage(ref syntax.Ref) (terminalRefStorage, bool) {
	if ref.Kind() != syntax.Identifier && ref.Kind() != syntax.Array {
		return terminalRefStorage{}, false
	}
	name, ok := e.function.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
	if !ok {
		return terminalRefStorage{}, false
	}
	if storage, found := e.refs[name]; found {
		return storage, true
	}
	if kind, found := e.locals[name]; found {
		return terminalRefStorage{base: e.localKey(name), kind: kind, sizes: []int{1}, scalar: true}, true
	}
	if e.shadow[name] {
		return terminalRefStorage{}, false
	}
	return terminalRefGlobal(e.function, name)
}

// bindExpression validates the complete source tree before any call can run.
func (e *terminalRefEvaluator) bindExpression(ref syntax.Ref, depth int) (value.ValueKind, bool) {
	if depth >= 128 {
		return value.UnknownValue, false
	}
	next := depth + 1
	node := ref.Node()
	switch ref.Kind() {
	case syntax.Integer:
		return value.IntegerValue, true
	case syntax.String:
		return value.StringValue, true
	case syntax.Identifier, syntax.Array:
		storage, ok := e.bindingStorage(ref)
		if !ok {
			return value.UnknownValue, false
		}
		count := int(node.Count)
		if ref.Kind() == syntax.Identifier {
			count = 0
		}
		if count > len(storage.sizes) || len(storage.sizes) > 1 && count != len(storage.sizes) {
			return value.UnknownValue, false
		}
		for i := 0; i < count; i++ {
			kind, known := e.bindExpression(ref.Arg(i), next)
			if !known || kind != value.IntegerValue {
				return value.UnknownValue, false
			}
			index, state := syntax.EvaluateConstant(ref.Arg(i), nil, e.function.NamePolicy)
			if state == syntax.ConstantFault || state == syntax.ConstantKnown && (!index.Constant() || index.Min < 0 || index.Min >= storage.sizes[i]) {
				return value.UnknownValue, false
			}
		}
		return storage.kind, true
	case syntax.Unary:
		if !strings.Contains(" + - ! ~ ", " "+ref.Symbol()+" ") {
			return value.UnknownValue, false
		}
		kind, ok := e.bindExpression(ref.Child(node.Left), next)
		return value.IntegerValue, ok && kind == value.IntegerValue
	case syntax.Binary:
		left, l := e.bindExpression(ref.Child(node.Left), next)
		right, r := e.bindExpression(ref.Child(node.Right), next)
		if !l || !r || left != right {
			return value.UnknownValue, false
		}
		if ref.Symbol() == "/" || ref.Symbol() == "%" {
			divisor, state := syntax.EvaluateConstant(ref.Child(node.Right), nil, e.function.NamePolicy)
			if state == syntax.ConstantFault || state == syntax.ConstantKnown && divisor.Constant() && divisor.Min == 0 {
				return value.UnknownValue, false
			}
		}
		if left == value.StringValue {
			if ref.Symbol() == "+" {
				return value.StringValue, true
			}
			return value.IntegerValue, ref.Symbol() == "==" || ref.Symbol() == "!=" || ref.Symbol() == "<>"
		}
		return value.IntegerValue, left == value.IntegerValue
	case syntax.Conditional:
		condition, ok := e.bindExpression(ref.Child(node.Left), next)
		first, a := e.bindExpression(ref.Child(node.Right), next)
		second, b := e.bindExpression(ref.Child(node.Third), next)
		return first, ok && condition == value.IntegerValue && a && b && first == second
	case syntax.Call:
		return e.bindMethod(ref, next)
	}
	return value.UnknownValue, false
}

func (e *terminalRefEvaluator) bindMethod(call syntax.Ref, depth int) (value.ValueKind, bool) {
	function, _, ok := CurrentCallee(e.authority, call.Symbol())
	if !ok || depth >= 128 || function.ReturnDirective != "#FUNCTION" && function.ReturnDirective != "#FUNCTIONS" {
		return value.UnknownValue, false
	}
	if _, builtin := verifierContractForCall(call.Symbol(), contracts.VerifierMethodKind, function.Profile, int(call.Node().Count)); builtin {
		return value.UnknownValue, false
	}
	function.RefParameters = summarySignatureRefs(function)
	function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
	if !verifySummarySignature(function) || len(function.Parameters) < int(call.Node().Count) {
		return value.UnknownValue, false
	}
	info, ok := callAdmissionParameterInfoFor(function)
	if !ok {
		return value.UnknownValue, false
	}
	targets := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	declarations, ok := summaryFunctionSourceDeclarations(function)
	if !ok {
		return value.UnknownValue, false
	}
	seen := make(map[string]bool)
	for _, declaration := range declarations {
		parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
		if !valid || parsed.constant || parsed.global || seen[parsed.name] || parsed.array && !parsed.ref {
			return value.UnknownValue, false
		}
		seen[parsed.name] = true
	}
	for i, target := range targets {
		base, selector, indexed := strings.Cut(target, ":")
		if indexed && selector != "0" {
			return value.UnknownValue, false
		}
		if i >= int(call.Node().Count) {
			if info.refs[i] || i >= len(function.ParameterOptional) || !function.ParameterOptional[i] || i >= len(function.ParameterDefaults) {
				return value.UnknownValue, false
			}
			defaultRef, parsed := syntax.Parse(syntax.NewArena(), function.ParameterDefaults[i], function.NamePolicy, function.SyntaxPolicy)
			if !parsed {
				return value.UnknownValue, false
			}
			defaultValue, state := syntax.EvaluateConstant(defaultRef, nil, function.NamePolicy)
			if state != syntax.ConstantKnown || defaultValue.Kind != info.kinds[i] || defaultValue.Kind == value.IntegerValue && !defaultValue.Constant() {
				return value.UnknownValue, false
			}
			continue
		}
		actual := call.Arg(i)
		if !info.refs[i] {
			kind, known := e.bindExpression(actual, depth+1)
			if !known || kind != info.kinds[i] {
				return value.UnknownValue, false
			}
			continue
		}
		if actual.Kind() != syntax.Identifier {
			return value.UnknownValue, false
		}
		storage, found := e.bindingStorage(actual)
		if !found || storage.kind != info.kinds[i] {
			return value.UnknownValue, false
		}
		matched := false
		for _, declaration := range declarations {
			parsed, valid := normalCompletionDeclarationWithPolicy(declaration.Source, function.NamePolicy, function.Profile, function.SyntaxPolicy)
			if parsed.name != base {
				continue
			}
			ref, validRef := terminalRefStorageFor(function, declaration.Source, true)
			if matched || !valid || !validRef || len(ref.sizes) != len(storage.sizes) {
				return value.UnknownValue, false
			}
			matched = true
		}
		if !matched {
			return value.UnknownValue, false
		}
	}
	if function.ReturnDirective == "#FUNCTIONS" {
		return value.StringValue, true
	}
	return value.IntegerValue, true
}

func terminalRefHasCall(ref syntax.Ref) bool {
	node := ref.Node()
	switch ref.Kind() {
	case syntax.Call:
		return true
	case syntax.Array:
		for i := range int(node.Count) {
			if terminalRefHasCall(ref.Arg(i)) {
				return true
			}
		}
	case syntax.Unary:
		return terminalRefHasCall(ref.Child(node.Left))
	case syntax.Binary:
		return terminalRefHasCall(ref.Child(node.Left)) || terminalRefHasCall(ref.Child(node.Right))
	case syntax.Conditional:
		return terminalRefHasCall(ref.Child(node.Left)) || terminalRefHasCall(ref.Child(node.Right)) || terminalRefHasCall(ref.Child(node.Third))
	}
	return false
}
