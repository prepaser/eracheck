package analysis

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type runtimeConfigCandidateKey struct {
	at     model.Location
	code   string
	source string
}

type pendingMetadataTarget struct {
	method, name string
	at           model.Location
}

func (a *projectAnalyzer) addRuntimeConfigCandidate(at model.Location, code, source, message string) {
	if a.runtimeConfigCandidates == nil {
		a.runtimeConfigCandidates = map[runtimeConfigCandidateKey]bool{}
	}
	key := runtimeConfigCandidateKey{at: at, code: code, source: source}
	if a.runtimeConfigCandidates[key] {
		return
	}
	a.runtimeConfigCandidates[key] = true
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
}

func (a *projectAnalyzer) runtimeFunctionOverrideDenied(name string) bool {
	settings := a.loader.Runtime
	if !settings.Loaded || settings.AllowFunctionOverloading != model.TriDisabled {
		return false
	}
	key := a.names.Function(name)
	spec, known := contracts.BuiltinView(key)
	engine := a.config.Engine
	if strings.TrimSpace(engine) == "" {
		engine = settings.Engine
	}
	return known && spec.Name == key && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinAvailable(spec, engine)
}

func (a *projectAnalyzer) runtimeStringAssignmentDenied(target model.Argument, operator string) bool {
	if a.loader.Runtime.SystemIgnoreStringSet != model.TriEnabled || operator != "=" {
		return false
	}
	declaration, known := a.runtimeArgumentDeclaration(target)
	return known && declaration.String
}

func (a *projectAnalyzer) runtimeArgumentDeclaration(argument model.Argument) (model.ValueDeclaration, bool) {
	if declaration, known := a.argumentDeclaration(argument); known {
		return declaration, true
	}
	declaration, _, known := contracts.SystemVariableDeclaration(a.names.Variable(argument.Actual.Name))
	return declaration, known
}

func (a *projectAnalyzer) validateRuntimeConfigOperand(reader expr.Reader, operand model.OperandRecord, at model.Location) {
	expressions := reader
	id := operand.Expr
	if !operand.Parsed() {
		store := model.NewExprStore()
		parsed, ok := model.ParseExpression(&store, readerText(reader, operand))
		if !ok {
			return
		}
		expressions, id = &store, parsed
	}
	a.validateRuntimeConfigExpression(expressions, id, at, "", false)
}

func readerText(reader expr.Reader, operand model.OperandRecord) string {
	if source, ok := reader.(interface{ Text(model.TextRef) string }); ok {
		return source.Text(operand.Text)
	}
	return ""
}

func (a *projectAnalyzer) validateRuntimeConfigExpression(reader expr.Reader, id model.ExprID, at model.Location, method string, first bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return
	}
	switch node.Kind {
	case model.ExprName, model.ExprArray:
		name := reader.Symbol(node.Symbol())
		count := 0
		if node.Kind == model.ExprArray {
			count = len(reader.ExprArgs(node))
		}
		metadataBare := first && count == 0 && a.runtimeMetadataBuiltin(method)
		if !metadataBare {
			a.validateRuntimeConfigNode(name, count, at)
		} else {
			a.deferMetadataTarget(method, name, at)
		}
		for _, child := range reader.ExprArgs(node) {
			a.validateRuntimeConfigExpression(reader, child, at, "", false)
		}
	case model.ExprCall:
		name := reader.Symbol(node.Symbol())
		for index, child := range reader.ExprArgs(node) {
			a.validateRuntimeConfigExpression(reader, child, at, name, index == 0)
		}
	default:
		for _, child := range node.Children() {
			if child != 0 {
				a.validateRuntimeConfigExpression(reader, child, at, "", false)
			}
		}
	}
}

func (a *projectAnalyzer) deferMetadataTarget(method, name string, at model.Location) {
	if a.functionsFinalized || !a.sourcesComplete || !a.names.FunctionKnown() || a.names.LegacyCultureAmbiguous(method) || a.loader.Runtime.SystemNoTarget != model.TriEnabled || a.runtimeFunctionOverrideDenied(method) {
		return
	}
	if _, declared := a.functionNames[a.names.FunctionDefinitionOrFunction(method)]; !declared {
		return
	}
	name = a.names.VariableReference(name)
	declaration, known, _ := a.runtimeVariableDeclaration(name)
	if known && declaration.Character {
		a.pendingMetadataTargets = append(a.pendingMetadataTargets, pendingMetadataTarget{method: method, name: name, at: at})
	}
}

func (a *projectAnalyzer) flushPendingMetadataTargets() {
	for _, pending := range a.pendingMetadataTargets {
		if a.runtimeFunctionOverrideDenied(pending.method) {
			continue
		}
		index, ok := a.functionIndex(pending.method)
		if !ok {
			continue
		}
		function := a.result.Functions[index]
		if function.Expression && function.Definite && !function.Ambiguous && !function.Duplicate && !a.symbols.IsAmbiguous(pending.method) {
			a.addRuntimeConfigCandidate(pending.at, "ERA156", fmt.Sprintf("%s:0", pending.name), fmt.Sprintf(
				"character variable %q requires an explicit target selector", pending.name,
			))
		}
	}
	a.pendingMetadataTargets = nil
}

func (a *projectAnalyzer) runtimeMetadataBuiltin(name string) bool {
	if !a.names.FunctionKnown() {
		key := Key(name)
		if key == "GETNUM" || key == "ERDNAME" {
			spec, ok := contracts.BuiltinView(key)
			return ok && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinAvailable(spec, a.config.Engine)
		}
		return false
	}
	if !a.metadataReferenceBuiltin(name) {
		return false
	}
	if a.runtimeFunctionOverrideDenied(name) {
		return true
	}
	if index, known := a.functionIndex(name); known {
		function := a.result.Functions[index]
		if a.current != nil && a.publish == index && !a.headerOpen {
			function = *a.current
		}
		return !function.Expression || !function.Definite || function.Ambiguous || function.Duplicate || !a.sourcesComplete || a.symbols.IsAmbiguous(name)
	}
	return true
}

func (a *projectAnalyzer) validateRuntimeConfigNode(name string, count int, at model.Location) {
	name = a.names.VariableReference(name)
	declaration, known, system := a.runtimeVariableDeclaration(name)
	if !known {
		return
	}
	if declaration.Character {
		if a.loader.Runtime.SystemNoTarget != model.TriEnabled {
			return
		}
		want := len(declaration.Dimensions) + 1
		if count != want {
			a.addRuntimeConfigCandidate(at, "ERA156", fmt.Sprintf("%s:%d", name, count), fmt.Sprintf(
				"character variable %q requires an explicit target selector", name,
			))
		}
		return
	}
	if count > 0 && system && len(declaration.Dimensions) == 0 {
		a.addRuntimeConfigCandidate(at, "ERA138", fmt.Sprintf("%s:%d", name, count), fmt.Sprintf(
			"scalar variable %q cannot have an index", name,
		))
	}
}

func (a *projectAnalyzer) runtimeVariableDeclaration(name string) (model.ValueDeclaration, bool, bool) {
	if symbol, known := a.variable(name); known {
		return model.ValueDeclaration{
			Dimensions: symbol.Dimensions, String: symbol.String, Character: symbol.Character,
			Constant: symbol.Constant, UnknownArray: symbol.UnknownArray, Ref: symbol.Ref,
		}, true, false
	}
	if !a.unknownConditionalVariable(name) {
		if global, ok := a.symbols.Global(a.names.Variable(name)); ok && global.Character && global.Count == 1 && !global.UnknownArray {
			return model.ValueDeclaration{
				Dimensions: global.Dimensions, Character: true, UnknownArray: global.UnknownArray,
			}, true, false
		}
	}
	declaration, _, known := contracts.SystemVariableDeclaration(a.names.Variable(name))
	return declaration, known, known
}
