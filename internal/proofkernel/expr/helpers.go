package expr

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func stateResultProfileSupported(profiles contracts.StateResultProfiles, profile EngineProfile) bool {
	switch profile {
	case EngineEmueraEM:
		return profiles.EmueraEM
	case EngineEmuera1824:
		return profiles.Emuera1824
	case EngineCommon:
		return profiles.EmueraEM && profiles.Emuera1824
	default:
		return false
	}
}

func stateResultValue(result contracts.StateResult) (Value, bool) {
	switch result.Kind {
	case contracts.StateResultInteger:
		return Constant(result.Integer), true
	case contracts.StateResultString:
		return String(result.String), true
	default:
		return Unknown(), false
	}
}

func summaryShortCircuitOperator(operator string) bool {
	return operator == "&&" || operator == "||" || operator == "^^" || operator == "!&" || operator == "!|"
}

func aggregateEvaluationArguments(c ExprCertificate, args []uint32) ([]uint32, bool) {
	if len(args) == 0 || args[0] == 0 || int(args[0]) >= len(c.Nodes) {
		return nil, false
	}
	array := c.Nodes[args[0]]
	if array.Kind == ExprFact {
		return args[1:], true
	}
	if array.Kind != ExprArray {
		return nil, false
	}
	selectors, ok := nodeArgs(c, array)
	if !ok {
		return nil, false
	}
	evaluated := make([]uint32, 0, len(selectors)+len(args)-1)
	evaluated = append(evaluated, args[1:]...)
	return append(evaluated, selectors...), true
}

func loadTimeReductionArguments(c ExprCertificate, id uint32, node ExprNode, args []uint32) ([]uint32, bool) {
	if node.Provenance != BuiltinProvenance || certificateSummaryCapability(c, node.Symbol) || !validZeroDivisionCallNodeAt(c, id, node) {
		return nil, false
	}
	switch key(node.Symbol) {
	case "GETNUM", "ERDNAME":
		if len(args) <= 1 || !zeroDivisionValidMetadataReference(c, args[0]) {
			return nil, false
		}
		if len(args) > 2 {
			if args[1] == 0 || int(args[1]) >= len(c.Nodes) {
				return nil, false
			}
			if !literalLoadReductionTerm(c, args[1]) {
				return args[1:2], true
			}
		}
		return args[1:], true
	case "REPLACE":
		if len(args) == 3 && c.Profile != EngineEmueraEM {
			return args, true
		}
		if len(args) != 4 {
			return nil, true
		}
		return args[3:4], true
	case "STRFORM":
		if len(args) != 1 {
			return nil, false
		}
		return args[:1], true
	case "STRJOIN":
		if len(args) == 0 {
			return nil, false
		}
		return args[1:], true
	case "VARSIZE", "MATCH", "CMATCH", "FINDELEMENT", "FINDLASTELEMENT", "ARRAYMSORT", "GDRAWG", "GDRAWCIMG":
		return args, true
	default:
		return args, true
	}
}

func literalLoadReductionTerm(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	if literalZeroExpression(c, id, make([]bool, len(c.Nodes))) {
		value, ok := verifyRoot(c, id)
		return ok && (value.Constant() || value.Kind == StringValue)
	}
	node := c.Nodes[id]
	if node.Kind != ExprCall || !loadTimeReductionFoldableCall(node.Symbol) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	args, ok = loadTimeReductionArguments(c, id, node, args)
	if !ok {
		return false
	}
	for _, child := range args {
		if !literalZeroExpression(c, child, make([]bool, len(c.Nodes))) {
			return false
		}
	}
	value, ok := verifyRoot(c, id)
	return ok && value.Kind == StringValue
}

func loadTimeReductionFoldableCall(name string) bool {
	switch key(name) {
	case "ABS", "HTML_STRINGLEN", "ISNUMERIC", "MONEYSTR", "POWER", "SIGN", "TOINT", "TOSTR":
		return true
	default:
		return false
	}
}

func key(input string) string { return strings.ToUpper(strings.TrimSpace(input)) }

func contractsVerifierMethod(name string, profile EngineProfile, arity int) (Contract, bool) {
	return contracts.VerifierContractForCall(name, contracts.VerifierMethodKind, profile, arity)
}

func certificateBuiltinMethod(c ExprCertificate, name string) bool {
	if c.UseVerifierContracts {
		return len(contracts.LookupVerifierContracts(name, contracts.VerifierMethodKind)) != 0
	}
	_, ok := c.Contracts[name]
	return ok
}

func certificateSummaryCapability(c ExprCertificate, name string) bool {
	if c.Summaries == nil {
		return false
	}
	normalized, ok := c.NamePolicy.Normalize(NameFunctions, name)
	if !ok {
		return false
	}
	_, ok = c.summary(normalized)
	return ok
}

func certificateMethodContract(c ExprCertificate, node ExprNode, args []Value) (Contract, bool) {
	if !c.UseVerifierContracts {
		contract, ok := c.Contracts[node.Symbol]
		return contract.ForArity(len(args)), ok
	}
	types := make([]string, len(args))
	children, _ := nodeArgs(c, node)
	for index, value := range args {
		types[index] = "unknown"
		switch value.Kind {
		case IntegerValue:
			types[index] = "integer"
		case StringValue:
			types[index] = "string"
		}
		if index < len(children) && int(children[index]) < len(c.Nodes) {
			if kind := c.Nodes[children[index]].Kind; kind == ExprFact || kind == ExprArray {
				types[index] += "|variable"
			}
		}
	}
	variants := ApplicableVerifierContracts(node.Symbol, VerifierMethodKind, c.Profile, len(args), types)
	contract, ok := JoinVerifierContracts(variants)
	if ok && node.Symbol == "DT_ROW_SET" && len(args) == 5 && len(children) == 5 && args[4].Kind == IntegerValue && args[4].Min >= 0 {
		safe := true
		for _, child := range children {
			if expressionContainsStatefulCall(c, child, map[uint32]bool{}) {
				safe = false
				break
			}
		}
		if safe {
			contract.Minimum = -2
		}
	}
	return contract, ok
}

func builtinResultForProfile(profile EngineProfile, name string, args []Value) (Value, bool) {
	if name == "TOSTR" && (len(args) != 1 || !args[0].Constant() || profile != EngineEmueraEM && args[0].Min < 0) {
		return Unknown(), false
	}
	if (name == "TOUPPER" || name == "TOLOWER") && (len(args) != 1 || args[0].Kind != StringValue || !verifierASCII(args[0].Text)) {
		return Unknown(), false
	}
	if profile != EngineEmueraEM && name == "TOUPPER" && strings.Contains(args[0].Text, "i") ||
		profile != EngineEmueraEM && name == "TOLOWER" && strings.Contains(args[0].Text, "I") {
		return Unknown(), false
	}
	return builtinResultUnprofiled(name, args)
}

func replayBuiltinSummaryFact(c ExprCertificate, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	contract, ok := certificateMethodContract(c, node, args)
	if !ok || contract.Disposition != "modeled" || !validArity(contract.MinArity, contract.MaxArity, len(args)) || node.Left == 0 || int(node.Left) >= len(c.Nodes) {
		return Unknown(), false
	}
	fact := c.Nodes[node.Left]
	if fact.Kind != ExprFact || !fact.Present {
		return Unknown(), false
	}
	name := ""
	if node.Symbol == "GETDOINGFUNCTION" && len(args) == 0 {
		name = "$CONTEXT:FUNCTION"
	} else if len(args) > 0 && args[0].Kind == StringValue {
		switch node.Symbol {
		case "ISDEFINED":
			if len(args) == 1 {
				if macro, valid := c.NamePolicy.NormalizeLiteral(NameVariables, args[0].Text); valid && macro != "" {
					name = "$ISDEFINED:" + macro
				}
			}
		case "EXISTMETH":
			if len(args) == 1 {
				name = "$EXISTMETH:" + args[0].Text
			}
		case "EXISTVAR":
			if len(args) == 1 {
				name = "$EXISTVAR:" + OrdinalIgnoreCaseFold(args[0].Text)
			}
		case "EXISTFUNCTION":
			if len(args) == 1 || len(args) == 2 && args[1].Constant() {
				name = "$EXISTFUNCTION:" + args[0].Text
				if len(args) == 2 && args[1].Min != 0 {
					name = "$EXISTFUNCTION_CI:" + policy.InvariantUpper(args[0].Text)
				}
			}
		}
	}
	if name == "" || fact.Symbol != name {
		return Unknown(), false
	}
	return replay(node.Left)
}

func aggregateName(name string) bool {
	switch name {
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
		return true
	default:
		return false
	}
}

func characterAggregateReference(c ExprCertificate, name string, ref ExprNode) bool {
	if !c.UseVerifierContracts || (name != "SUMCARRAY" && name != "MINCARRAY" && name != "MAXCARRAY") ||
		(ref.Kind != ExprFact && ref.Kind != ExprArray) {
		return false
	}
	target, ok := c.NamePolicy.Normalize(NameVariables, ref.Symbol)
	if !ok {
		return false
	}
	if c.ArrayDeclarations != nil {
		if declaration, found := c.ArrayDeclarations.LookupArrayDeclaration(target); found {
			return declaration.CharacterData && !declaration.StringType && len(declaration.Dimensions) == 1 && ref.Count <= 2 &&
				arrayDeclarationProofMatches(c, target, declaration)
		}
	}
	spec, ok := contracts.SystemVariable(target)
	if !ok || spec.Storage != contracts.VariableCharacter || spec.Value != contracts.VariableInteger || spec.Rank > 1 ||
		spec.Rank == 0 && (name != "SUMCARRAY" || c.Profile != EngineEmuera1824) || ref.Count > uint32(spec.Rank)+1 {
		return false
	}
	switch c.Profile {
	case EngineEmueraEM:
		return spec.EmueraEM
	case EngineEmuera1824:
		return spec.Emuera1824
	default:
		return spec.EmueraEM && spec.Emuera1824
	}
}

func certificateArrayReadBound(c ExprCertificate, name string, indexes []Value) bool {
	if c.ArrayDeclarations == nil {
		return false
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(name)
	if !ok && len(indexes) == 1 && indexes[0].Kind == IntegerValue && indexes[0].Constant() && validSystemSlotIndex(c, name, indexes[0].Min) {
		return true
	}
	if !ok || !arrayDeclarationProofMatches(c, name, declaration) || declaration.CharacterData || len(declaration.Dimensions) == 0 || len(declaration.Dimensions) > 2 || !c.NamePolicy.Equal(NameVariables, declaration.Name, name) || declaration.Source == "" || declaration.Digest != evidence.DigestText(declaration.Source) {
		return false
	}
	dimensions := declaration.Dimensions
	if len(indexes) == 0 && len(dimensions) == 1 {
		indexes = []Value{Constant(0)}
	}
	if len(indexes) == 0 || len(indexes) != len(dimensions) {
		return false
	}
	for index, value := range indexes {
		if !value.Known() || value.Min < 0 || value.Max >= dimensions[index] {
			return false
		}
	}
	return true
}

func builtinCertificateCompletes(c ExprCertificate, id uint32, node ExprNode) bool {
	args, ok := nodeArgs(c, node)
	if !ok {
		return false
	}
	switch node.Symbol {
	case "RAND":
		if len(args) != 1 || !certificatePrefixCompletesAt(c, args[0], make([]bool, len(c.Nodes))) {
			return false
		}
		bound, valid := verifyRoot(c, args[0])
		return valid && bound.Kind == IntegerValue && bound.Known() && bound.Min > 0
	case "GETBIT":
		if len(args) != 2 || !certificatePrefixCompletesAt(c, args[0], make([]bool, len(c.Nodes))) ||
			!certificatePrefixCompletesAt(c, args[1], make([]bool, len(c.Nodes))) {
			return false
		}
		value, valid := verifyRoot(c, args[1])
		return valid && value.Known() && value.Min >= 0 && value.Max <= 63
	case "STRLENS", "STRLENSU":
		if len(args) != 1 || !certificatePrefixCompletesAt(c, args[0], make([]bool, len(c.Nodes))) {
			return false
		}
		kind, known := zeroDivisionActualKind(c, args[0])
		return known && kind == StringValue
	case "TOSTR":
		if len(args) < 1 || len(args) > 2 || !certificatePrefixCompletesAt(c, args[0], make([]bool, len(c.Nodes))) {
			return false
		}
		input, ok := verifyRoot(c, args[0])
		if !ok || !input.Known() {
			return false
		}
		if len(args) == 2 {
			format, valid := verifyRoot(c, args[1])
			return valid && format.Kind == StringValue && literalReductionFormatSafe(format.Text) &&
				certificatePrefixCompletesAt(c, args[1], make([]bool, len(c.Nodes)))
		}
		_, ok = verifyRoot(c, id)
		return ok
	case "ERDNAME", "GETNUM", "GETNUMB":
		value, valid := verifyRoot(c, id)
		return node.ERDName != nil && valid && value.Tracked()
	case "EXISTCSV":
		value, valid := verifyRoot(c, id)
		return valid && value.Constant()
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
		if len(args) == 0 {
			return false
		}
		if _, proofOK := authenticatedAggregateProof(c, id, node); !proofOK {
			return false
		}
		children, childrenOK := aggregateEvaluationArguments(c, args)
		if !childrenOK {
			return false
		}
		for _, child := range children {
			if !certificatePrefixCompletesAt(c, child, make([]bool, len(c.Nodes))) {
				return false
			}
		}
		value, valid := verifyRoot(c, id)
		return valid && value.Constant()
	case "REPLACE":
		values, valid := replayCallArgs(c, node, func(child uint32) (Value, bool) { return verifyRoot(c, child) })
		if !valid || len(values) != 3 || !literalStringCallArgs(c, node, values) {
			return false
		}
		_, exact := ExactReplaceLiteral(values[0].Text, values[1].Text, values[2].Text)
		return exact
	case "GETVAR", "GETVARS":
		if len(args) != 1 || int(args[0]) >= len(c.Nodes) || c.Nodes[args[0]].Kind != ExprString || c.Nodes[args[0]].Provenance != LiteralProvenance {
			return false
		}
		target := c.Nodes[args[0]].Symbol
		arena := syntax.NewArena()
		ref, parsed := syntax.Parse(arena, target, c.NamePolicy, c.SyntaxPolicy)
		if !parsed || ref.Kind() != syntax.Identifier && ref.Kind() != syntax.Array {
			return false
		}
		indexes := make([]Value, len(ref.Args()))
		for index, argument := range ref.Args() {
			value, state := syntax.EvaluateConstant(argument, nil, c.NamePolicy)
			if state != syntax.ConstantKnown {
				return false
			}
			indexes[index] = value
		}
		value, valid := verifyRoot(c, id)
		return valid && value.Tracked() && certificateArrayReadBound(c, ref.Symbol(), indexes)
	default:
		evaluated := evaluatedCallArguments(c, node, args)
		containsIncrement := false
		for _, child := range evaluated {
			if certificateContainsIncrement(c, child, make([]bool, len(c.Nodes))) {
				containsIncrement = true
				break
			}
		}
		if !containsIncrement {
			if !contracts.ConstantIntegerBuiltin(node.Symbol, c.Profile, len(args)) || len(args) != len(evaluated) {
				return false
			}
			values := make([]int, len(args))
			for i, arg := range args {
				if !certificatePrefixCompletes(c, arg) {
					return false
				}
				value, valid := verifyRoot(c, arg)
				if !valid || !value.Constant() {
					return false
				}
				values[i] = value.Min
			}
			_, valid := pkvalue.IntegerBuiltin(node.Symbol, values)
			return valid
		}
		values := make([]Value, len(evaluated))
		for index, child := range evaluated {
			value, valid := verifyRoot(c, child)
			if !valid {
				return false
			}
			values[index] = value
		}
		contract, valid := certificateMethodContract(c, node, values)
		if !valid || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || len(contract.MutationTargets) != 0 {
			return false
		}
		value, valid := verifyRoot(c, id)
		return valid && value.Tracked()
	}
}

func certificateContainsIncrement(c ExprCertificate, id uint32, active []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || active[id] {
		return false
	}
	active[id] = true
	defer func() { active[id] = false }()
	node := c.Nodes[id]
	if node.Kind == ExprUnary && (node.Symbol == "++" || node.Symbol == "--" || node.Symbol == "++post" || node.Symbol == "--post") {
		return true
	}
	var children []uint32
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		children = []uint32{node.Left}
	case ExprBinary:
		children = []uint32{node.Left, node.Right}
	case ExprConditional:
		children = []uint32{node.Left, node.Right, node.Third}
	case ExprCall, ExprArray:
		if node.Left != 0 && certificateContainsIncrement(c, node.Left, active) {
			return true
		}
		children, _ = nodeArgs(c, node)
	}
	for _, child := range children {
		if certificateContainsIncrement(c, child, active) {
			return true
		}
	}
	return false
}

func ValidLiteralXMLDocument(value string) bool { return xmlproof.ValidLiteralXMLDocument(value) }
func InvalidXMLXPath(value string) bool         { return xmlproof.InvalidXMLXPath(value) }
func XMLXPathCanSelectNodes(value string) bool  { return xmlproof.XMLXPathCanSelectNodes(value) }

func htmlStringLinesConsumesMarkup(source string) bool {
	return HTMLStringLinesConsumesMarkup(source)
}

func htmlStringLinesWidthNonPositive(width int32, fontSize int) bool {
	return HTMLStringLinesWidthNonPositive(width, fontSize)
}

func canonicalTarget(input string, policy NamePolicy, syntaxPolicy SyntaxPolicy) (string, bool) {
	if input == "" {
		return "", false
	}
	arena := syntax.NewArena()
	ref, ok := syntax.Parse(arena, input, policy, syntaxPolicy)
	if !ok || ref.Kind() != syntax.Identifier && ref.Kind() != syntax.Array {
		return "", false
	}
	base, ok := policy.Normalize(NameVariables, ref.Symbol())
	if !ok || base == "" {
		return "", false
	}
	if ref.Kind() == syntax.Identifier {
		return base, true
	}
	var result strings.Builder
	result.WriteString(base)
	for _, argument := range ref.Args() {
		value, exact := canonicalTargetIndex(argument)
		if !exact {
			return "", false
		}
		result.WriteByte(':')
		result.WriteString(strconv.Itoa(value))
	}
	return result.String(), true
}

func canonicalTargetIndex(ref syntax.Ref) (int, bool) {
	node := ref.Node()
	if node.Kind == syntax.Integer {
		return node.Value, true
	}
	operator := ref.Symbol()
	if node.Kind != syntax.Unary || operator != "-" && operator != "+" {
		return 0, false
	}
	value, exact := canonicalTargetIndex(ref.Child(node.Left))
	if !exact || operator != "-" {
		return value, exact
	}
	if value == -value && value != 0 {
		return 0, false
	}
	return -value, true
}

func namedSetterTargetBound(c ExprCertificate, args []uint32) bool {
	if len(args) < 2 || len(args) > 5 || c.ArrayDeclarations == nil || int(args[0]) >= len(c.Nodes) {
		return false
	}
	value, valid := verifyRoot(c, args[0])
	if !valid || value.Kind != StringValue {
		return false
	}
	name, valid := canonicalTarget(value.Text, c.NamePolicy, c.SyntaxPolicy)
	if !valid || strings.Contains(name, ":") {
		return false
	}
	declaration, found := c.ArrayDeclarations.LookupArrayDeclaration(name)
	if !found || !arrayDeclarationProofMatches(c, name, declaration) || !summaryArrayDeclarationShape(declaration) || len(declaration.Dimensions) != 1 || declaration.Source == "" || declaration.Digest != evidence.DigestText(declaration.Source) {
		return false
	}
	trimmed := strings.TrimSpace(declaration.Source)
	rest := ""
	switch {
	case trimmed == "#DIMS" || len(trimmed) > len("#DIMS") && strings.HasPrefix(trimmed, "#DIMS") && strings.ContainsRune(" \t", rune(trimmed[len("#DIMS")])):
		rest = strings.TrimSpace(strings.TrimPrefix(trimmed, "#DIMS"))
	case trimmed == "#DIM" || len(trimmed) > len("#DIM") && strings.HasPrefix(trimmed, "#DIM") && strings.ContainsRune(" \t", rune(trimmed[len("#DIM")])):
		rest = strings.TrimSpace(strings.TrimPrefix(trimmed, "#DIM"))
	default:
		return false
	}
	parts, split := syntax.SplitTopLevel(rest)
	if !split || len(parts) == 0 {
		return false
	}
	fields := strings.Fields(parts[0])
	if len(fields) == 0 || !c.NamePolicy.Equal(NameVariables, fields[len(fields)-1], name) {
		return false
	}
	for _, modifier := range fields[:len(fields)-1] {
		switch key(modifier) {
		case "GLOBAL", "SAVEDATA", "DYNAMIC", "STATIC":
		default:
			return false
		}
	}
	return true
}

func replayERDNameCall(node ExprNode, args []Value, c ExprCertificate, failure *ExpressionFailure) (Value, bool) {
	if node.ERDName == nil || !node.ERDName.Valid() || node.Provenance != BuiltinProvenance {
		return Unknown(), false
	}
	children, ok := nodeArgs(c, node)
	if !ok || len(children) == 0 || int(children[0]) >= len(c.Nodes) {
		return Unknown(), false
	}
	variable := c.Nodes[children[0]].Symbol
	if variable == "" {
		return Unknown(), false
	}
	if node.Symbol == "ERDNAME" {
		if len(args) < 2 || len(args) > 3 || !args[1].Constant() {
			return Unknown(), false
		}
		dimension, explicit, valid := erdDimension(args)
		if !valid {
			return Unknown(), false
		}
		name, found := node.ERDName.QueryName(variable, args[1].Min, dimension, explicit)
		if !found {
			recordExpressionFailure(failure, "application", "erd-name-query-failed", 0)
		}
		return String(name), found
	}
	if node.Symbol != "GETNUM" && node.Symbol != "GETNUMB" || len(args) < 2 || len(args) > 3 || args[1].Kind != StringValue {
		return Unknown(), false
	}
	dimension, explicit := 1, false
	valid := true
	if node.Symbol == "GETNUM" {
		dimension, explicit, valid = erdDimension(args)
	} else if len(args) != 2 {
		valid = false
	}
	if !valid {
		return Unknown(), false
	}
	index, found := node.ERDName.QueryIndex(variable, args[1].Text, dimension, explicit)
	return Constant(index), found
}

func erdDimension(args []Value) (int, bool, bool) {
	if len(args) == 2 {
		return 1, false, true
	}
	if len(args) != 3 || !args[2].Constant() || args[2].Min < 1 || args[2].Min > 3 {
		return 0, false, false
	}
	return args[2].Min, true, true
}
