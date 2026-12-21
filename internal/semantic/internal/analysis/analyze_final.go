package analysis

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func functionSignature(header model.FunctionHeader) model.FunctionSignature {
	signature := model.FunctionSignature{}
	for _, parameter := range header.Parameters {
		signature.Names = append(signature.Names, parameter.Name)
		signature.Dimensions = append(signature.Dimensions, append([]int(nil), parameter.Dimensions...))
		signature.Strings = append(signature.Strings, parameter.String)
		signature.TypeKnown = append(signature.TypeKnown, parameter.TypeKnown)
		signature.Refs = append(signature.Refs, parameter.Ref)
		signature.Optional = append(signature.Optional, parameter.Optional)
		signature.BindingUnknown = append(signature.BindingUnknown, parameter.BindingUnknown)
	}
	return signature
}

func (a *projectAnalyzer) signature(index int) model.FunctionSignature {
	if signature, ok := a.signatures[index]; ok {
		return signature
	}
	if a.signatures == nil {
		a.signatures = make(map[int]model.FunctionSignature)
	}
	signature := functionSignature(a.result.Functions[index].Header)
	a.signatures[index] = signature
	return signature
}

func (a *projectAnalyzer) argument(source string) model.Argument {
	store := a.expressionScratch()
	defer store.Rollback(store.Mark())
	id, ok := model.ParseExpression(store, source)
	if !ok {
		return model.Argument{Source: source}
	}
	return a.parsedArgument(store, id, source)
}

func (a *projectAnalyzer) operandArgument(reader model.IRReader, operand model.OperandRecord) model.Argument {
	source := reader.Text(operand.Text)
	if !operand.Parsed() {
		return a.argument(source)
	}
	return a.parsedArgument(reader, operand.Expr, source)
}

func (a *projectAnalyzer) callArguments(reader model.IRReader, span model.OperandRange) []model.Argument {
	operands := reader.Operands(span)
	arguments := make([]model.Argument, len(operands))
	for i, operand := range operands {
		arguments[i] = a.operandArgument(reader, operand)
	}
	return arguments
}

func (a *projectAnalyzer) parsedArgument(store expr.Reader, id model.ExprID, source string) model.Argument {
	argument := model.Argument{Source: source, Parsed: true}
	node, _ := store.Expr(id)
	argument.ValueString, argument.ValueKnown = a.expressionValueType(store, id)
	argument.Integer, argument.IntegerKnown = a.semanticInteger(store, id)
	switch node.Kind {
	case model.ExprName:
		if value, exact, valid := expr.ParseExponent(store.Symbol(node.Symbol()), a.config.Engine); valid {
			argument.Integer, argument.IntegerKnown = value, exact
			return argument
		}
		argument.Actual.Kind = model.ActualName
	case model.ExprArray:
		argument.Actual.Kind = model.ActualElement
		if node.Count == 0 {
			argument.Actual.Kind = model.ActualWholeArray
		}
		argument.Actual.Suffix, argument.Actual.Exact = a.semanticArraySuffix(store, node)
	default:
		argument.Actual.Kind = model.ActualInvalid
	}
	if argument.Actual.Kind == model.ActualInvalid {
		return argument
	}
	argument.Actual.Name = a.names.VariableReference(store.Symbol(node.Symbol()))
	if a.unknownConditionalVariable(argument.Actual.Name) {
		return argument
	}
	if index, local := a.locals[argument.Actual.Name]; local {
		symbol := a.result.Variables[index]
		if symbol.TypeKnown {
			argument.Local = true
			argument.Declared = true
			argument.Declaration = model.ValueDeclaration{
				Dimensions: append([]int(nil), symbol.Dimensions...), String: symbol.String,
				Character: symbol.Character, Ref: symbol.Ref, Constant: symbol.Constant, UnknownArray: symbol.UnknownArray,
			}
		}
	} else if symbol, local := a.qualifiedLocal(argument.Actual.Name); local {
		if symbol.TypeKnown {
			argument.Local = true
			argument.Declared = true
			argument.Declaration = model.ValueDeclaration{
				Dimensions: append([]int(nil), symbol.Dimensions...), String: symbol.String,
				Character: symbol.Character, Ref: symbol.Ref, Constant: symbol.Constant, UnknownArray: symbol.UnknownArray,
			}
		}
	} else if symbol, global := a.symbols.Global(argument.Actual.Name); global {
		if symbol.Count == 1 && (symbol.Known || symbol.Character) {
			argument.Declared = true
			argument.Declaration = model.ValueDeclaration{
				Dimensions: append([]int(nil), symbol.Dimensions...), String: symbol.String, Character: symbol.Character,
				Constant: symbol.Constant, UnknownArray: symbol.UnknownArray,
			}
		}
	}
	return argument
}

func (a *projectAnalyzer) semanticArraySuffix(store expr.Reader, node model.ExprNode) (string, bool) {
	var suffix strings.Builder
	for index, id := range store.ExprArgs(node) {
		value, ok := a.semanticInteger(store, id)
		if !ok {
			value, ok = a.namedArrayIndex(store, node, id, index)
		}
		if !ok {
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value))
	}
	return suffix.String(), true
}

func (a *projectAnalyzer) semanticInteger(store expr.Reader, id model.ExprID) (int, bool) {
	result := expr.EvaluateID(store, id, a.constants, a.names.Variable, a.resolveIntegerCall)
	return result.Value, result.Known
}

type lazySourceDeclarations struct {
	names, possible map[string]bool
	unknown         bool
}

func (a *projectAnalyzer) validateLazy(project model.Project, manifest model.LazyManifest) {
	for _, problem := range manifest.Problems {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: problem.At, Code: "ERA173", Message: problem.Message,
		})
	}
	if len(manifest.Providers) == 0 {
		return
	}
	wanted := make(map[string]bool, len(manifest.Providers))
	for _, provider := range manifest.Providers {
		wanted[provider.Path] = true
	}
	declared := map[string]*lazySourceDeclarations{}
	for _, source := range project.SourceView() {
		path := model.NormalizeLazyPath("", source.Path)
		if !wanted[path] {
			continue
		}
		entry := declared[path]
		if entry == nil {
			entry = &lazySourceDeclarations{names: map[string]bool{}, possible: map[string]bool{}}
			declared[path] = entry
		}
		entry.unknown = entry.unknown || source.DecodingAmbiguous || source.SourceSetAmbiguous || source.LoaderEffectsOpaque
		if isHeader(source) {
			continue
		}
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			statement := source.StatementAt(line.Statement)
			if symbols.UncertainFunctionName(line, statement) {
				entry.unknown = true
			}
			if statement.Kind != model.StatementFunction {
				if line.Ambiguous && (strings.HasPrefix(statement.Text, "@") || strings.HasPrefix(statement.Text, "[[")) {
					entry.unknown = true
				}
				continue
			}
			name, known := a.names.FunctionDefinition(statement.Name)
			if !known {
				entry.unknown = true
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if line.Ambiguous || line.ConditionalDepth != 0 && a.config.Defines == nil || !ok ||
				record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0 {
				entry.possible[name] = true
			} else {
				entry.names[name] = true
			}
		}
	}
	for name, provider := range manifest.Providers {
		functions := declared[provider.Path]
		message := ""
		if functions == nil {
			message = fmt.Sprintf("lazy-loading provider file for %q is absent from the analyzed source set", name)
		} else if key := a.names.FunctionDefinitionOrFunction(name); !functions.names[key] && !functions.possible[key] && !functions.unknown {
			message = fmt.Sprintf("lazy-loading provider file does not declare function %q", name)
		}
		if message != "" {
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: provider.At, Code: "ERA173", Message: message,
			})
		}
	}
}
