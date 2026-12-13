package defaults

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) orderedHeaderConstruction(report *Report, function model.FunctionSymbol, store *model.ExprStore, id, root model.ExprID, index int, description string, subnames bool) headerValidation {
	node, ok := store.Node(id)
	if !ok {
		return headerValid
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		status := headerValid
		body := model.ParseFormattedBody(store.Symbol(node.FormattedSource()), e.Policy.Runtime())
		model.WalkFormattedBodyDirectExpressions(store.Symbol(node.FormattedSource()), model.DefaultSyntaxPolicy(), func(source string, role model.FormattedExpressionRole) {
			if status != headerValid {
				return
			}
			parsed := model.NewExprStore()
			root, ok := model.ParseExpression(&parsed, source)
			if !ok {
				status = headerUnknown
				return
			}
			status = e.orderedHeaderConstruction(report, function, &parsed, root, 0, index, description, subnames)
			if status == headerValid && role == model.FormattedCondition && e.Initial != nil {
				if isString, known := e.Initial.LoaderExpressionType(function.Name, &parsed, root); known && isString {
					report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("%s %d has a nonnumeric formatted condition", description, index+1)))
					status = headerInvalid
				}
			}
		})
		if status != headerValid {
			return status
		}
		if body.Invalid {
			report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("%s %d has an invalid formatted alignment", description, index+1)))
			return headerInvalid
		}
		if !body.Complete {
			return headerUnknown
		}
	}
	for _, child := range expressionChildren(store, node) {
		if node.Kind == model.ExprArray && e.Initial != nil {
			if term, ok := store.Node(child); ok && term.Kind == model.ExprName && !term.Grouped() {
				_, resolution := e.Initial.ResolveLoaderSelector(function.Name, store.Symbol(node.Symbol()), -1, store.Symbol(term.Symbol()), true)
				if resolution == initial.SelectorUnknown {
					return headerUnknown
				}
				if resolution == initial.SelectorKey {
					continue
				}
			}
		}
		if status := e.orderedHeaderConstruction(report, function, store, child, root, index, description, subnames); status != headerValid {
			return status
		}
	}
	if (node.Kind == model.ExprName || node.Kind == model.ExprArray) && function.Definite && !function.Ambiguous && e.Policy.VariableKnown() && e.Symbols != nil {
		raw := store.Symbol(node.Symbol())
		name := e.Policy.Variable(raw)
		if name != "__INT_MAX__" && name != "__INT_MIN__" && (len(raw) == 0 || raw[0] < '0' || raw[0] > '9') {
			parameter := model.FunctionParameter{Name: raw}
			scope := e.scope(function.Name, function.At.File)
			_, _, binding := e.binding(scope, parameter)
			if binding == LookupUnknown {
				return headerUnknown
			}
			if binding == LookupAbsent {
				if !e.SourcesComplete || !strings.EqualFold(strings.TrimSpace(e.Config.World), "closed") || e.unknownParameter(scope, parameter) {
					return headerUnknown
				}
				if _, ok := e.Symbols.Function(name); ok {
					return headerUnknown
				}
				if _, ok := contracts.Builtin(name); ok {
					return headerUnknown
				}
				if _, ok := contracts.SystemVariable(name); ok {
					return headerUnknown
				}
				message := fmt.Sprintf("%s %d references an undeclared variable %q", description, index+1, raw)
				if description == "default value for argument" {
					message = fmt.Sprintf("default value for argument %d is not a compile-time term", index+1)
				}
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", message))
				return headerInvalid
			}
		}
	}
	if node.Kind == model.ExprArray && function.Definite && !function.Ambiguous && e.SourcesComplete && e.Policy.VariableKnown() && e.Symbols != nil {
		name := store.Symbol(node.Symbol())
		decl, _, status := e.binding(e.scope(function.Name, function.At.File), model.FunctionParameter{Name: name})
		if status == LookupKnown {
			args := store.ExprArgs(node)
			shape := check.ConstructionSelector(decl, args, e.Loader.Runtime.SystemNoTarget)
			if shape == check.ConstructionUncertain {
				return headerUnknown
			}
			if shape == check.ConstructionRank {
				if description == "function argument" && id == root {
					parameters := make([]model.FunctionParameter, index+1)
					parameters[index] = function.Header.Parameters[index]
					if issues := contracts.CheckFunctionParameterRanks(function.At, parameters); len(issues) > 0 {
						report.Candidates = append(report.Candidates, issues...)
						return headerInvalid
					}
				}
				prefix := fmt.Sprintf("%s %d", description, index+1)
				if description == "function argument" {
					prefix += " subscript"
				}
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", prefix+" has an invalid variable selector"))
				return headerInvalid
			}
		}
	}
	if (node.Kind == model.ExprName || node.Kind == model.ExprArray) && e.Symbols != nil && e.Policy.VariableKnown() && e.Policy.Variable(store.Symbol(node.Symbol())) == "RAND" && function.Definite && !function.Ambiguous && e.SourcesComplete {
		if _, exists := e.Symbols.Global("RAND"); !exists {
			args := store.ExprArgs(node)
			zero := node.Kind == model.ExprName
			if node.Kind == model.ExprArray && len(args) == 1 {
				id := args[0]
				for {
					value, ok := store.Node(id)
					if !ok {
						break
					}
					if value.Kind == model.ExprInteger {
						zero = value.Integer() == 0
						break
					}
					if value.Kind != model.ExprUnary || store.Symbol(value.Symbol()) != "+" {
						break
					}
					id = value.Left
				}
			}
			if zero {
				switch e.Loader.Runtime.CompatiRAND {
				case model.TriUnknown:
					return headerUnknown
				case model.TriDisabled:
					report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("%s %d has an invalid RAND selector", description, index+1)))
					return headerInvalid
				}
			}
		}
	}
	if node.Kind == model.ExprUnary && function.Definite && !function.Ambiguous && e.SourcesComplete && e.Policy.VariableKnown() && e.Symbols != nil {
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			if target, ok := store.Node(node.Left); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
				name := store.Symbol(target.Symbol())
				if e.constVariableForHeader(function, name) {
					report.Candidates = append(report.Candidates, headerConstructionDiagnostic(function.At, e.Policy.VariableReference(name)))
					return headerInvalid
				}
			}
		}
	}
	if e.Initial != nil && e.Initial.LoaderOperatorInvalid(function.Name, store, node) {
		prefix := fmt.Sprintf("%s %d", description, index+1)
		if description == "function argument" {
			prefix += " subscript"
		}
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", prefix+" has an invalid operator"))
		return headerInvalid
	}
	if node.Kind != model.ExprCall {
		return headerValid
	}
	if e.uncertainBuiltinBinding(store, id) {
		return headerUnknown
	}
	var warnings []model.DiagnosticCandidate
	name, reason := e.invalidMethod(store, node, function.Name, false, true, &warnings)
	if name == "" {
		return headerValid
	}
	if subnames && reason == "undefined method" {
		return headerUnknown
	}
	report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("%s %d has an invalid %q call: %s", description, index+1, name, reason)))
	return headerInvalid
}

func (e *Engine) headerConstructionIssue(function model.FunctionSymbol, source string) (string, bool) {
	if !function.Definite || function.Ambiguous || !e.SourcesComplete {
		return "", false
	}

	if !strings.ContainsAny(source, "+-!~") {
		return "", false
	}
	name := ""
	invalidUnary := func(text string) bool {
		return model.HasAdjacentUnaryOperators(text, model.DefaultSyntaxPolicy()) ||
			model.HasInvalidNegatedPostfix(text, model.DefaultSyntaxPolicy())
	}
	invalidSyntax := invalidUnary(source)
	inspect := func(source string) {
		if name != "" || invalidSyntax {
			return
		}
		if invalidUnary(source) {
			invalidSyntax = true
			return
		}
		if !e.Policy.VariableKnown() || e.Symbols == nil {
			return
		}
		if !strings.Contains(source, "++") && !strings.Contains(source, "--") {
			return
		}
		store := model.NewExprStore()
		root, ok := model.ParseExecutionExpressionWithPolicy(&store, source, model.DefaultSyntaxPolicy())
		if !ok {
			return
		}
		var visit func(model.ExprID)
		visit = func(id model.ExprID) {
			if name != "" {
				return
			}
			node, ok := store.Node(id)
			if !ok {
				return
			}
			if node.Kind == model.ExprUnary {
				op := store.Symbol(node.Symbol())
				if op == "++" || op == "--" || op == "++post" || op == "--post" {
					if target, ok := store.Node(node.Left); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
						candidate := store.Symbol(target.Symbol())
						if e.constVariableForHeader(function, candidate) {
							name = e.Policy.VariableReference(candidate)
							return
						}
					}
				}
			}
			for _, child := range expressionChildren(&store, node) {
				visit(child)
			}
		}
		visit(root)
	}
	model.WalkFormattedStringExpressions(source, model.DefaultSyntaxPolicy(), inspect)
	inspect(source)
	if name != "" || invalidSyntax {
		return name, true
	}
	return "", false
}

func (e *Engine) constVariableForHeader(function model.FunctionSymbol, name string) bool {
	base, remote, qualified := symbols.SplitQualifiedLocal(name)
	owner, path := function.Name, function.At.File
	if qualified {
		name = base
		owner = e.Policy.Function(remote)
		view, ok := e.Symbols.Function(owner)
		if !ok || view.Symbol.Ambiguous || !view.Symbol.Definite {
			return false
		}
		path = view.Symbol.At.File
	}
	name = e.Policy.Variable(name)
	variable, status := e.Symbols.Variable(owner, path, name)
	if status == symbols.LookupUnknown {
		return false
	}
	if status == symbols.LookupKnown && variable.Count > 0 {
		return variable.Count == 1 && variable.TypeKnown && variable.Constant
	}
	if qualified || e.Symbols.IsConditionalGlobal(name) {
		return false
	}
	global, known := e.Symbols.Global(name)
	if known {
		return global.Count == 1 && global.Known && global.Constant
	}
	spec, known := contracts.SystemVariable(name)
	return known && systemVariableAvailable(spec, e.Config.Engine) && spec.Constant
}
