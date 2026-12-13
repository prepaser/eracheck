package contracts

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func CheckRequiredArguments(
	at model.Location,
	target string,
	arguments []model.Argument,
	signature model.FunctionSignature,
	allowOmitted bool,
) []model.DiagnosticCandidate {
	return checkRequiredArguments(at, target, len(signature.Names), func(index int) string {
		if index >= len(arguments) {
			return ""
		}
		return arguments[index].Source
	}, signature.Refs, signature.Optional, signature.BindingUnknown, allowOmitted)
}

func CheckRequiredArgumentSources(
	at model.Location,
	target string,
	arguments []string,
	refs, optional, bindingUnknown []bool,
	allowOmitted bool,
) []model.DiagnosticCandidate {
	return checkRequiredArguments(at, target, len(refs), func(index int) string {
		if index >= len(arguments) {
			return ""
		}
		return arguments[index]
	}, refs, optional, bindingUnknown, allowOmitted)
}

func checkRequiredArguments(
	at model.Location,
	target string,
	count int,
	source func(int) string,
	refs, optional, bindingUnknown []bool,
	allowOmitted bool,
) []model.DiagnosticCandidate {
	if allowOmitted {
		return nil
	}
	var issues []model.DiagnosticCandidate
	for i := 0; i < count; i++ {
		if boolAt(refs, i) || boolAt(optional, i) || boolAt(bindingUnknown, i) || model.TrimSyntaxSpace(source(i), model.DefaultSyntaxPolicy()) != "" {
			continue
		}
		issues = append(issues, model.DiagnosticCandidate{
			At: at, Code: "ERA174",
			Message: fmt.Sprintf("argument %d for %q cannot be omitted", i+1, target),
		})
	}
	return issues
}

func CheckRefArgument(
	at model.Location,
	target string,
	index int,
	source string,
	argument model.Argument,
	parameter model.RefParameter,
) []model.DiagnosticCandidate {
	if model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy()) == "" {
		return []model.DiagnosticCandidate{refIssue(at, target, index, "cannot be omitted")}
	}
	if !argument.Parsed {
		return nil
	}
	if argument.Actual.Kind == model.ActualInvalid {
		return []model.DiagnosticCandidate{refIssue(at, target, index, "must be an array variable")}
	}
	if argument.Local || argument.Declared {
		declaration := argument.Declaration
		if declaration.Character {
			return []model.DiagnosticCandidate{refIssue(at, target, index, "cannot reference a character variable")}
		}
		switch {
		case declaration.Constant:
			return []model.DiagnosticCandidate{refIssue(at, target, index, "cannot reference a CONST variable")}
		case parameter.TypeKnown && declaration.String != parameter.String:
			return []model.DiagnosticCandidate{refIssue(at, target, index, "has the wrong value type")}
		case refRankKnown(parameter) && declarationRank(declaration.Dimensions) != declarationRank(parameter.Dimensions):
			return []model.DiagnosticCandidate{refIssue(at, target, index, fmt.Sprintf(
				"has rank %d; rank %d expected",
				declarationRank(declaration.Dimensions), declarationRank(parameter.Dimensions),
			))}
		default:
			return nil
		}
	}
	if declaration, reason, known := generatedReferenceDeclaration(argument.Actual.Name); known {
		if reason != "" {
			return []model.DiagnosticCandidate{refIssue(at, target, index, reason)}
		}
		if declaration.Constant {
			return []model.DiagnosticCandidate{refIssue(at, target, index, "cannot reference a CONST variable")}
		}
		if parameter.TypeKnown && declaration.String != parameter.String {
			return []model.DiagnosticCandidate{refIssue(at, target, index, "has the wrong value type")}
		}
		if refRankKnown(parameter) && declarationRank(declaration.Dimensions) != declarationRank(parameter.Dimensions) {
			return []model.DiagnosticCandidate{refIssue(at, target, index, fmt.Sprintf(
				"has rank %d; rank %d expected",
				declarationRank(declaration.Dimensions), declarationRank(parameter.Dimensions),
			))}
		}
		return nil
	}
	return nil
}

func generatedReferenceDeclaration(name string) (model.ValueDeclaration, string, bool) {
	declaration, storage, known := SystemVariableDeclaration(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))
	if !known {
		return model.ValueDeclaration{}, "", false
	}
	if storage == VariableCharacter {
		return model.ValueDeclaration{}, "cannot reference a character variable", true
	}
	if storage == VariableEngine {
		return model.ValueDeclaration{}, "cannot reference a pseudo variable", true
	}
	declaration.Character = false
	return declaration, "", true
}

func CheckRefArguments(
	at model.Location,
	target string,
	arguments []model.Argument,
	signature model.FunctionSignature,
) []model.DiagnosticCandidate {
	var issues []model.DiagnosticCandidate
	for i := range signature.Names {
		if !boolAt(signature.Refs, i) {
			continue
		}
		argument := model.Argument{}
		if i < len(arguments) {
			argument = arguments[i]
		}
		issues = append(issues, CheckRefArgument(at, target, i, argument.Source, argument, model.RefParameter{
			String:     boolAt(signature.Strings, i),
			TypeKnown:  boolAt(signature.TypeKnown, i),
			Dimensions: dimensionsAt(signature.Dimensions, i),
		})...)
	}
	return issues
}

func CheckArgumentTypes(
	at model.Location,
	target string,
	arguments []model.Argument,
	signature model.FunctionSignature,
	autoConvert, expression bool,
) []model.DiagnosticCandidate {
	var issues []model.DiagnosticCandidate
	for i, argument := range arguments {
		if i >= len(signature.Strings) || boolAt(signature.Refs, i) || !boolAt(signature.TypeKnown, i) ||
			!argument.ValueKnown || argument.ValueString == signature.Strings[i] ||
			autoConvert && !argument.ValueString && signature.Strings[i] {
			continue
		}
		expected := "numeric"
		if signature.Strings[i] {
			expected = "string"
		}
		prefix, noun := "argument", "literal"
		if expression {
			prefix, noun = "expression argument", "value"
		}
		issues = append(issues, model.DiagnosticCandidate{
			At: at, Code: "ERA154",
			Message: fmt.Sprintf("%s %d for %q is a %s %s; %s parameter expected",
				prefix, i+1, target, valueKind(argument.ValueString), noun, expected),
		})
	}
	return issues
}

func CheckFunctionParameters(at model.Location, parameters []model.FunctionParameter) []model.DiagnosticCandidate {
	return checkFunctionParameters(at, parameters, nil)
}

func CheckFunctionParametersWithConstants(at model.Location, parameters []model.FunctionParameter, constants map[string]int) []model.DiagnosticCandidate {
	return checkFunctionParameters(at, parameters, func(name string) bool {
		_, ok := constants[name]
		if !ok {
			_, ok = constants[strings.ToUpper(name)]
		}
		return ok
	})
}

func CheckFunctionParametersWithConstantNames(at model.Location, parameters []model.FunctionParameter, constants map[string]struct{}) []model.DiagnosticCandidate {
	return checkFunctionParameters(at, parameters, func(name string) bool {
		_, ok := constants[name]
		return ok
	})
}

func CheckFunctionParametersWithConstantLookup(at model.Location, parameters []model.FunctionParameter, isConstant func(string) bool) []model.DiagnosticCandidate {
	return checkFunctionParameters(at, parameters, isConstant, nil)
}

func CheckFunctionParametersWithConstantLookupAndBuiltin(at model.Location, parameters []model.FunctionParameter, isConstant func(string) bool, builtin func(string) bool) []model.DiagnosticCandidate {
	return checkFunctionParameters(at, parameters, isConstant, builtin)
}

func checkFunctionParameters(at model.Location, parameters []model.FunctionParameter, isConstant func(string) bool, builtin ...func(string) bool) []model.DiagnosticCandidate {
	var allowed func(string) bool
	if len(builtin) > 0 {
		allowed = builtin[0]
	}
	return checkFunctionParametersForEngine(at, parameters, isConstant, "", allowed, nil)
}

func CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at model.Location, parameters []model.FunctionParameter, isConstant func(string) bool, builtin func(string) bool, engine string) []model.DiagnosticCandidate {
	return checkFunctionParametersForEngine(at, parameters, isConstant, engine, builtin, nil)
}

func CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(
	at model.Location,
	parameters []model.FunctionParameter,
	isConstant func(string) bool,
	builtin func(string) bool,
	engine string,
	stringIndex func(string, int, string) bool,
) []model.DiagnosticCandidate {
	return checkFunctionParametersForEngine(at, parameters, isConstant, engine, builtin, stringIndex)
}

func checkFunctionParametersForEngine(at model.Location, parameters []model.FunctionParameter, isConstant func(string) bool, engine string, builtin func(string) bool, stringIndex func(string, int, string) bool) []model.DiagnosticCandidate {
	var issues []model.DiagnosticCandidate
	for i, parameter := range parameters {
		reason := ""
		switch {
		case parameter.Name == "":
			reason = "is empty"
		case !parameter.Assignable:
			reason = "must be an assignable variable"
		case parameter.Constant:
			reason = "must be assignable, but its private variable is CONST"
		case formalParameterRankMismatch(parameter):
			reason = formalParameterRankMessage(parameter)
		case !parameter.Ref && parameter.Term != "" && !constantFormalTerm(parameter.Term, isConstant, builtin, engine, stringIndex):
			reason = "subscript must be a compile-time constant"
		case !parameter.Ref && isReadonlyFormal(parameter, isConstant):
			reason = "must be assignable, but its destination is read-only"
		case parameter.Default == "":
			continue
		case parameter.Ref:
			issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA176", Message: fmt.Sprintf(
				"REF argument %d cannot have a default value", i+1,
			)})
			continue
		case !parameter.Private && !parameter.BindingUnknown && parameter.Name != "ARG" && parameter.Name != "ARGS":
			reason = "cannot have a default value"
			issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA176", Message: fmt.Sprintf(
				"non-private argument %d %s", i+1, reason,
			)})
			continue
		case parameter.DefaultTypeKnown && parameter.TypeKnown && parameter.DefaultString != parameter.String:
			issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA176", Message: fmt.Sprintf(
				"default value for argument %d has the wrong type", i+1,
			)})
			continue
		default:
			continue
		}
		issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA176", Message: fmt.Sprintf(
			"function argument %d %s", i+1, reason,
		)})
	}
	return issues
}

func CheckFunctionParameterRanks(at model.Location, parameters []model.FunctionParameter) []model.DiagnosticCandidate {
	var issues []model.DiagnosticCandidate
	for index, parameter := range parameters {
		if !formalParameterRankMismatch(parameter) {
			continue
		}
		issues = append(issues, model.DiagnosticCandidate{
			At: at, Code: "ERA176", Message: fmt.Sprintf("function argument %d %s", index+1, formalParameterRankMessage(parameter)),
		})
	}
	return issues
}

func formalParameterRankMismatch(parameter model.FunctionParameter) bool {
	if parameter.Term == "" {
		return false
	}
	if parameter.Ref && !parameter.Indexed && parameter.Term == parameter.Name+":0" {
		return false
	}
	want, known := formalParameterRank(parameter)
	if !known {
		return false
	}
	got, ok := formalTermRank(parameter.Term)
	if ok && parameter.Character && len(parameter.Dimensions) == 1 && got == 1 {
		return false
	}
	return ok && got != want
}

func formalParameterRankMessage(parameter model.FunctionParameter) string {
	want, _ := formalParameterRank(parameter)
	got, _ := formalTermRank(parameter.Term)
	return fmt.Sprintf("has rank %d; rank %d expected", got, want)
}

func formalParameterRank(parameter model.FunctionParameter) (int, bool) {
	if parameter.Name == "ARG" || parameter.Name == "ARGS" {
		return 1, true
	}
	if len(parameter.Dimensions) == 0 {
		return 0, false
	}
	rank := len(parameter.Dimensions)
	if parameter.Character {
		rank++
	}
	return rank, true
}

func formalTermRank(term string) (int, bool) {
	_, suffix, indexed := strings.Cut(term, ":")
	if !indexed {
		return 0, true
	}
	cursor := model.NewSyntaxCursor(suffix)
	depth, rank := 0, 1
	for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
		switch token.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ":":
			if depth == 0 {
				rank++
			}
		}
		if depth < 0 {
			return 0, false
		}
	}
	return rank, depth == 0
}

func CheckFunctionParameterExtent(
	at model.Location,
	parameter model.FunctionParameter,
	index int,
	resolve func(string, int, string) (int, bool),
) []model.DiagnosticCandidate {
	if resolve == nil {
		return nil
	}
	if parameter.Ref || parameter.Name == "ARG" || parameter.Name == "ARGS" || parameter.UnknownArray || len(parameter.Dimensions) == 0 {
		return nil
	}
	sources, ok := formalParameterIndexSources(parameter.Term)
	if !ok {
		return nil
	}
	var issues []model.DiagnosticCandidate
	explicitCharacter := parameter.Character && len(sources) == len(parameter.Dimensions)+1
	for indexDimension, source := range sources {
		dimension, lookupDimension := indexDimension, indexDimension
		if explicitCharacter {
			dimension--
		} else if parameter.Character {
			lookupDimension++
		}
		if dimension < 0 || dimension >= len(parameter.Dimensions) || parameter.Dimensions[dimension] <= 0 {
			continue
		}
		value, known := resolve(parameter.Name, lookupDimension, source)
		if !known || value >= 0 && value < parameter.Dimensions[dimension] {
			continue
		}
		issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA176", Message: fmt.Sprintf(
			"function argument %d subscript %d is outside its declared extent", index+1, dimension+1,
		)})
	}
	return issues
}

func formalParameterIndexSources(term string) ([]string, bool) {
	_, suffix, indexed := strings.Cut(term, ":")
	if !indexed {
		return nil, false
	}
	cursor := model.NewSyntaxCursor(suffix)
	depth, start := 0, 0
	var sources []string
	for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
		switch token.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ":":
			if depth == 0 {
				sources = append(sources, strings.TrimSpace(suffix[start:token.Byte]))
				start = token.Byte + token.Width
			}
		}
		if depth < 0 {
			return nil, false
		}
	}
	if depth != 0 {
		return nil, false
	}
	return append(sources, strings.TrimSpace(suffix[start:])), true
}

func isReadonlyFormal(parameter model.FunctionParameter, isConstant func(string) bool) bool {
	if parameter.Private {
		return false
	}
	if isConstant != nil && isConstant(parameter.Name) {
		return true
	}
	spec, known := SystemVariable(parameter.Name)
	return known && !spec.Writable
}

func constantFormalTerm(source string, isConstant func(string) bool, builtin func(string) bool, engine string, stringIndex func(string, int, string) bool) bool {
	base, suffix, indexed := strings.Cut(source, ":")
	if !indexed {
		return true
	}
	store := model.NewExprStore()
	cursor := model.NewSyntaxCursor(suffix)
	depth, start, dimension := 0, 0, 0
	check := func(end int) bool {
		store.Reset()
		id, ok := model.ParseExpression(&store, suffix[start:end])
		return ok && constantFormalIndex(&store, id, isConstant, engine, builtin, stringIndex, model.TrimSyntaxSpace(base, model.DefaultSyntaxPolicy()), dimension)
	}
	for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
		switch token.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ":":
			if depth == 0 {
				if !check(token.Byte) {
					return false
				}
				dimension++
				start = token.Byte + token.Width
			}
		}
		if depth < 0 {
			return false
		}
	}
	return depth == 0 && check(len(suffix))
}

func constantFormalIndex(store *model.ExprStore, id model.ExprID, isConstant func(string) bool, engine string, builtin func(string) bool, stringIndex func(string, int, string) bool, variable string, dimension int) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return stringIndex == nil || stringIndex(variable, dimension, store.Symbol(node.Symbol()))
	case model.ExprName:
		if isConstant == nil {
			return false
		}
		name := model.TrimSyntaxSpace(store.Symbol(node.Symbol()), model.DefaultSyntaxPolicy())
		return isConstant(name)
	case model.ExprCall:
		rawName := model.TrimSyntaxSpace(store.Symbol(node.Symbol()), model.DefaultSyntaxPolicy())
		name := strings.ToUpper(rawName)
		if builtin != nil && !builtin(rawName) {
			return false
		}
		spec, ok := Builtin(name)
		if !ok || !spec.Foldable || spec.MethodSupport != BuiltinModeled || !BuiltinAvailable(spec, engine) || !constantBuiltinCall(store, node, spec, engine) {
			return false
		}
		if builtin != nil && (name == "GETNUM" || name == "ERDNAME") {
			arguments := store.Args(node)
			if len(arguments) >= 2 {
				reference, ok := store.Node(arguments[0])
				if ok && (reference.Kind == model.ExprName || reference.Kind == model.ExprArray) {
					key, ok := store.Node(arguments[1])
					if ok && key.Kind == model.ExprString {
						return !key.FormattedDynamic()
					}
					return constantFormalIndex(store, arguments[1], isConstant, engine, builtin, stringIndex, variable, dimension)
				}
			}
		}
		for _, argument := range store.Args(node) {
			if value, ok := store.Node(argument); ok && value.Kind == model.ExprString {
				continue
			}
			if !constantFormalIndex(store, argument, isConstant, engine, builtin, stringIndex, variable, dimension) {
				return false
			}
		}
		return true
	case model.ExprUnary:
		return constantFormalIndex(store, node.Left, isConstant, engine, builtin, stringIndex, variable, dimension)
	case model.ExprBinary:
		return constantFormalIndex(store, node.Left, isConstant, engine, builtin, stringIndex, variable, dimension) && constantFormalIndex(store, node.Right, isConstant, engine, builtin, stringIndex, variable, dimension)
	case model.ExprConditional:
		return constantFormalIndex(store, node.Left, isConstant, engine, builtin, stringIndex, variable, dimension) && constantFormalIndex(store, node.Right, isConstant, engine, builtin, stringIndex, variable, dimension) && constantFormalIndex(store, node.Third, isConstant, engine, builtin, stringIndex, variable, dimension)
	case model.ExprArray:
		name := model.TrimSyntaxSpace(store.Symbol(node.Symbol()), model.DefaultSyntaxPolicy())
		if !constantFormalArray(name, isConstant, engine) {
			return false
		}
		for index, argument := range store.Args(node) {
			if !constantFormalIndex(store, argument, isConstant, engine, builtin, stringIndex, name, index) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func constantFormalArray(name string, isConstant func(string) bool, engine string) bool {
	if isConstant != nil {
		return isConstant(name)
	}
	spec, known := SystemVariable(strings.ToUpper(name))
	if !known || spec.Name != "ITEMPRICE" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "", "common", "emuera-em", "emuera-1824":
		return true
	default:
		return false
	}
}

func CheckDuplicateFunctionParameters(at model.Location, parameters []model.FunctionParameter) []model.DiagnosticCandidate {
	return checkDuplicateFunctionParameters(at, parameters, nil)
}

func CheckDuplicateFunctionParametersWithResolver(at model.Location, parameters []model.FunctionParameter, resolve func(string, int, string) (string, bool)) []model.DiagnosticCandidate {
	return checkDuplicateFunctionParameters(at, parameters, resolve)
}

func checkDuplicateFunctionParameters(at model.Location, parameters []model.FunctionParameter, resolve func(string, int, string) (string, bool)) []model.DiagnosticCandidate {
	seen := map[string]int{}
	var issues []model.DiagnosticCandidate
	for i, parameter := range parameters {
		term := canonicalFormalTerm(parameter.Term, resolve)
		if term == "" {
			continue
		}
		if first, ok := seen[term]; ok {
			issues = append(issues, model.DiagnosticCandidate{At: at, Code: "ERA175", Message: fmt.Sprintf(
				"function argument %d duplicates argument %d", i+1, first+1,
			)})
			continue
		}
		seen[term] = i
	}
	return issues
}

func canonicalFormalTerm(source string, resolve func(string, int, string) (string, bool)) string {
	base, suffix, indexed := strings.Cut(source, ":")
	if !indexed {
		return source
	}
	parts := []string{model.TrimSyntaxSpace(base, model.DefaultSyntaxPolicy())}
	cursor := model.NewSyntaxCursor(suffix)
	depth, start, dimension := 0, 0, 0
	for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
		switch token.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ":":
			if depth == 0 {
				parts = append(parts, canonicalFormalIndexText(model.TrimSyntaxSpace(base, model.DefaultSyntaxPolicy()), dimension, suffix[start:token.Byte], resolve))
				dimension++
				start = token.Byte + token.Width
			}
		}
	}
	parts = append(parts, canonicalFormalIndexText(model.TrimSyntaxSpace(base, model.DefaultSyntaxPolicy()), dimension, suffix[start:], resolve))
	return strings.Join(parts, ":")
}

func canonicalFormalIndexText(variable string, dimension int, source string, resolve func(string, int, string) (string, bool)) string {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if resolve != nil {
		if value, ok := resolve(variable, dimension, source); ok {
			return value
		}
	}
	return source
}

func boolAt(values []bool, index int) bool {
	return index < len(values) && values[index]
}

func dimensionsAt(values [][]int, index int) []int {
	if index >= len(values) {
		return nil
	}
	return values[index]
}

func refIssue(at model.Location, target string, index int, reason string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{
		At: at, Code: "ERA172",
		Message: fmt.Sprintf("REF argument %d for %q %s", index+1, target, reason),
	}
}

func declarationRank(dimensions []int) int {
	if len(dimensions) == 0 {
		return 1
	}
	return len(dimensions)
}

func refRankKnown(parameter model.RefParameter) bool {
	return parameter.TypeKnown
}

func constantBuiltinCall(store *model.ExprStore, node model.ExprNode, spec BuiltinSpec, engine string) bool {
	contract := spec.MethodContractForEngine(engine)
	if contract == nil {
		return false
	}
	arguments := store.Args(node)
	if len(arguments) < contract.Min || contract.Max >= 0 && len(arguments) > contract.Max {
		return false
	}
	for index, id := range arguments {
		if index >= len(contract.Strings) || index < len(contract.TypeKnown) && !contract.TypeKnown[index] {
			continue
		}
		argument, ok := store.Node(id)
		if !ok || argument.Kind != model.ExprString && argument.Kind != model.ExprInteger {
			continue
		}
		if argument.Kind == model.ExprString != contract.Strings[min(index, len(contract.Strings)-1)] {
			return false
		}
	}
	return true
}

func valueKind(stringValue bool) string {
	if stringValue {
		return "string"
	}
	return "numeric"
}
