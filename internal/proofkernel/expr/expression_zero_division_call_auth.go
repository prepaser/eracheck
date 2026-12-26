package expr

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

func validZeroDivisionCallNodeAt(c ExprCertificate, id uint32, node ExprNode) bool {
	if node.Provenance != BuiltinProvenance && node.Provenance != SummaryProvenance {
		return false
	}
	if node.Provenance == BuiltinProvenance {
		if !certificateBuiltinMethod(c, node.Symbol) || certificateSummaryCapability(c, node.Symbol) {
			return false
		}
		contract, ok := zeroDivisionBuiltinContract(c, node)
		return ok && contract.Disposition == "modeled" &&
			(contract.ArgumentPolicy == "eager" || contract.ArgumentPolicy == "eager-prefix")
	}
	bundle, ok := c.summary(node.Symbol)
	if !ok || bundle.Name != keyWithPolicy(node.Symbol, c.NamePolicy, NameFunctions) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || !validZeroDivisionSummaryArity(len(args), bundle) {
		return false
	}
	for index, child := range args {
		if index >= len(bundle.ParameterKinds) {
			return false
		}
		formalKind := bundle.ParameterKinds[index]
		if formalKind != UnknownValue {
			actualKind, known := zeroDivisionActualKind(c, child)
			if known && actualKind != formalKind {
				return false
			}
		}
	}
	for index := range args {
		if index < len(bundle.RefParameters) && bundle.RefParameters[index] {
			if id == 0 || c.Source == "" || !bundle.ReadOnlyRefParameter(index) || c.SummaryActuals == nil {
				return false
			}
			proofs, exists := c.SummaryActuals[id]
			proof, proofExists := proofs[index]
			if !exists || !proofExists || !proof.Matches(node.Symbol, index, id, evidence.DigestText(c.Source)) ||
				!summaryActualEvaluationMatches(c, proof) {
				return false
			}
		}
	}
	return true
}

func zeroDivisionBuiltinContract(c ExprCertificate, node ExprNode) (Contract, bool) {
	if !c.UseVerifierContracts {
		contract, ok := c.Contracts[node.Symbol]
		return contract, ok && validArity(contract.MinArity, contract.MaxArity, int(node.Count))
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return Contract{}, false
	}
	actualTypes := make([]string, len(args))
	for index, child := range args {
		if child == 0 && xmlGetOmittedOutput(c, node, index) {
			continue
		}
		if index == 2 && child != 0 && int(child) < len(c.Nodes) &&
			(c.NamePolicy.Equal(NameFunctions, node.Symbol, "XML_GET") || c.NamePolicy.Equal(NameFunctions, node.Symbol, "XML_GET_BYNAME")) &&
			validXMLGetOutputReference(c, c.Nodes[child]) {
			actualTypes[index] = "variable"
			continue
		}
		actualTypes[index] = zeroDivisionActualContractType(c, child)
	}
	variants := ApplicableVerifierContracts(node.Symbol, VerifierMethodKind, c.Profile, len(args), actualTypes)
	return JoinVerifierContracts(variants)
}

func validXMLGetOutputReference(c ExprCertificate, node ExprNode) bool {
	if arrayReferenceValid(c, node, true, true, true) {
		return true
	}
	name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
	spec, system := contracts.SystemVariable(name)
	if !known || !system || node.Kind != ExprFact || c.Profile != EngineEmueraEM || !spec.EmueraEM ||
		spec.Value != contracts.VariableString || spec.Rank != 1 || !spec.Writable || spec.Constant ||
		spec.Storage != contracts.VariableLocal && spec.Storage != contracts.VariableGlobal || c.FunctionOwner == "" {
		return false
	}
	reader, ok := c.ArrayDeclarations.(interface {
		SystemSlotProof(string) (SystemSlotProof, bool)
	})
	context, bound := c.EvaluationSources.(EvaluationContextReader)
	if !ok || !bound {
		return false
	}
	proof, available := reader.SystemSlotProof(name)
	if !available {
		return false
	}
	statement := proof.Statement()
	digest, identity, valid := context.LookupEvaluationContext(statement)
	return valid && digest == c.ArrayCatalogDigest && proof.Matches(evidence.SystemSlotProofInput{
		Name: name, Owner: c.FunctionOwner, Identity: identity, SourceDigest: digest,
		NameRevision: c.NamePolicy.Revision(), SyntaxRevision: c.SyntaxPolicy.Revision(),
		Statement: statement, Profile: uint8(c.Profile),
	})
}

func zeroDivisionActualContractType(c ExprCertificate, id uint32) string {
	if id == 0 || int(id) >= len(c.Nodes) {
		return "unknown"
	}
	node := c.Nodes[id]
	switch node.Kind {
	case ExprInteger:
		if node.Provenance == LiteralProvenance && node.Value.Constant() {
			return "integer"
		}
	case ExprString:
		if node.Provenance == LiteralProvenance {
			return "string"
		}
	case ExprFact:
		value, valid := replayFact(c, node)
		if valid {
			switch value.Kind {
			case IntegerValue:
				return "integer|variable"
			case StringValue:
				return "string|variable"
			default:
				return "unknown|variable"
			}
		}
	case ExprArray:
		if kind, known := zeroDivisionArrayKind(c, node); known {
			if kind == StringValue {
				return "string|variable"
			}
			if kind == IntegerValue {
				return "integer|variable"
			}
		}
		return "unknown|variable"
	case ExprCall:
		switch key(node.Symbol) {
		case "ABS", "GCREATE", "GCREATEFROMFILE", "GCREATED", "HTML_STRINGLEN", "ISNUMERIC", "POWER", "RAND", "SIGN", "TOINT":
			return "integer"
		case "MONEYSTR", "TOSTR":
			return "string"
		case "GETNUM":
			if zeroDivisionKnownMetadataCall(c, node, "GETNUM") {
				return "integer"
			}
			return "unknown"
		case "ERDNAME":
			if zeroDivisionKnownMetadataCall(c, node, "ERDNAME") {
				return "string"
			}
			return "unknown"
		}
	}
	if kind, known := zeroDivisionActualKind(c, id); known {
		if kind == IntegerValue {
			return "integer"
		}
		if kind == StringValue {
			return "string"
		}
	}
	return "unknown"
}

func zeroDivisionSourceBound(c ExprCertificate) bool {
	if c.Source == "" {
		return false
	}
	source := c
	if c.SourceRoot != 0 {
		source.Root = c.SourceRoot
	}
	if c.verifiedSource != nil && c.verifiedSource.text == c.Source && c.verifiedSource.root == source.Root {
		return true
	}
	return verifySourceExpression(c.Source, source)
}

func zeroDivisionKnownRANDSelector(c ExprCertificate, node ExprNode) bool {
	name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
	if !known || name != "RAND" || !c.UseVerifierContracts || !zeroDivisionSourceBound(c) {
		return false
	}
	spec, ok := contracts.SystemVariable(name)
	if !ok || spec.Value != contracts.VariableInteger || spec.Storage != contracts.VariableEngine || spec.Rank != 1 {
		return false
	}
	switch c.Profile {
	case EngineCommon:
		if !spec.EmueraEM || !spec.Emuera1824 {
			return false
		}
	case EngineEmueraEM:
		if !spec.EmueraEM {
			return false
		}
	case EngineEmuera1824:
		if !spec.Emuera1824 {
			return false
		}
	default:
		return false
	}
	if c.ArrayDeclarations != nil {
		if _, shadowed := c.ArrayDeclarations.LookupArrayDeclaration(name); shadowed {
			return false
		}
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) != 1 {
		return false
	}
	kind, known := zeroDivisionActualKind(c, args[0])
	return known && kind == IntegerValue && literalZeroDivisionConstructionValid(c, args[0], make([]bool, len(c.Nodes)))
}

func zeroDivisionKnownMetadataCall(c ExprCertificate, node ExprNode, expected string) bool {
	name, known := c.NamePolicy.Normalize(NameFunctions, node.Symbol)
	if !known || name != expected || node.Provenance != BuiltinProvenance || !c.UseVerifierContracts || certificateSummaryCapability(c, name) || !zeroDivisionSourceBound(c) {
		return false
	}
	args, ok := nodeArgs(c, node)
	if !ok || len(args) == 0 || !zeroDivisionValidMetadataReference(c, args[0]) {
		return false
	}
	contract, ok := contracts.VerifierContractForCall(name, contracts.VerifierMethodKind, c.Profile, int(node.Count))
	return ok && contract.Disposition == "modeled" && (name != "GETNUM" || contract.Result == contracts.ResultBounded)
}

func zeroDivisionValidMetadataReference(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	node := c.Nodes[id]
	if node.Kind != ExprFact {
		return false
	}
	name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
	if !known {
		return false
	}
	if spec, ok := contracts.SystemVariable(name); ok {
		if name == "RAND" || spec.Rank < 1 || spec.Rank > 3 {
			return false
		}
		switch c.Profile {
		case EngineCommon:
			return spec.EmueraEM && spec.Emuera1824
		case EngineEmueraEM:
			return spec.EmueraEM
		case EngineEmuera1824:
			return spec.Emuera1824
		default:
			return false
		}
	}
	if c.ArrayDeclarations == nil {
		return false
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(name)
	return ok && len(declaration.Dimensions) >= 1 && len(declaration.Dimensions) <= 3 &&
		c.NamePolicy.Equal(NameVariables, declaration.Name, name) && declaration.Source != "" &&
		declaration.Digest == evidence.DigestText(declaration.Source) && arrayDeclarationProofMatches(c, name, declaration)
}

func zeroDivisionActualKind(c ExprCertificate, id uint32) (ValueKind, bool) {
	return zeroDivisionActualKindDepth(c, id, 0)
}

func zeroDivisionActualKindDepth(c ExprCertificate, id uint32, depth int) (kind ValueKind, known bool) {
	if id == 0 || int(id) >= len(c.Nodes) || depth >= len(c.Nodes) {
		return UnknownValue, false
	}
	if memo := c.zeroDivisionMemo; memo != nil {
		if memo.kindDone[id] {
			return memo.kinds[id], memo.kindKnown[id]
		}
		defer func() {
			memo.kinds[id], memo.kindKnown[id], memo.kindDone[id] = kind, known, true
		}()
	}
	node := c.Nodes[id]
	switch node.Kind {
	case ExprInteger:
		return IntegerValue, node.Provenance == LiteralProvenance && node.Value.Constant()
	case ExprString:
		return StringValue, node.Provenance == LiteralProvenance
	case ExprFact:
		if value, valid := replayFact(c, node); valid && value.Tracked() {
			return value.Kind, true
		}
		// Construction needs the type even when evaluation has no value yet.
		if shape, ok := boundShape(c, node.Symbol); ok && shape.IsNumericScalar() && !shape.IsConstant() {
			return IntegerValue, true
		}
		return UnknownValue, false
	case ExprUnary:
		return IntegerValue, validZeroDivisionUnaryOperator(node.Symbol)
	case ExprBinary:
		if node.Symbol == "+" || node.Symbol == "*" {
			left, leftKnown := zeroDivisionActualKindDepth(c, node.Left, depth+1)
			right, rightKnown := zeroDivisionActualKindDepth(c, node.Right, depth+1)
			if node.Symbol == "*" {
				if leftKnown && rightKnown {
					if left == IntegerValue && right == IntegerValue {
						return IntegerValue, true
					}
					if left == StringValue && right == IntegerValue || left == IntegerValue && right == StringValue {
						return StringValue, true
					}
					return UnknownValue, false
				}
				if leftKnown && left == StringValue || rightKnown && right == StringValue {
					return StringValue, true
				}
				return UnknownValue, false
			}
			if leftKnown && rightKnown {
				return left, left == right
			}
			if leftKnown {
				return left, true
			}
			return right, rightKnown
		}
		return IntegerValue, validZeroDivisionBinaryOperator(node.Symbol)
	case ExprConditional:
		left, leftKnown := zeroDivisionActualKindDepth(c, node.Right, depth+1)
		right, rightKnown := zeroDivisionActualKindDepth(c, node.Third, depth+1)
		if leftKnown && rightKnown {
			return left, left == right
		}
		if leftKnown {
			return left, true
		}
		return right, rightKnown
	case ExprSubstitution:
		return zeroDivisionActualKindDepth(c, node.Left, depth+1)
	case ExprArray:
		return zeroDivisionArrayKind(c, node)
	case ExprCall:
		name := key(node.Symbol)
		if (name == "GETBIT" || name == "XML_RELEASE" || HasResourceArgumentGuards(name)) && node.Provenance == BuiltinProvenance && c.UseVerifierContracts {
			if _, ok := contractsVerifierMethod(node.Symbol, c.Profile, int(node.Count)); ok {
				if contracts.MethodReturnTypes[name] == contracts.StateResultString {
					return StringValue, true
				}
				return IntegerValue, true
			}
		}
		switch key(node.Symbol) {
		case "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "BARSTR", "MAX", "MIN", "LIMIT", "INRANGE":
			if node.Provenance == BuiltinProvenance && validZeroDivisionCallNodeAt(c, id, node) {
				if contracts.MethodReturnTypes[key(node.Symbol)] == contracts.StateResultString {
					return StringValue, true
				}
				return IntegerValue, true
			}
		case "ABS", "GCREATE", "GCREATEFROMFILE", "GCREATED", "HTML_STRINGLEN", "ISNUMERIC", "POWER", "RAND", "SIGN", "TOINT":
			return IntegerValue, true
		case "MONEYSTR", "TOSTR":
			return StringValue, true
		case "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
			args, ok := nodeArgs(c, node)
			if ok && node.Provenance == BuiltinProvenance && len(args) >= 1 && len(args) <= 3 &&
				args[0] != 0 && int(args[0]) < len(c.Nodes) &&
				characterAggregateReference(c, node.Symbol, c.Nodes[args[0]]) {
				return IntegerValue, true
			}
		case "GETLINESTR":
			if node.Provenance == BuiltinProvenance && c.UseVerifierContracts {
				if _, ok := contractsVerifierMethod(node.Symbol, c.Profile, int(node.Count)); ok {
					return StringValue, true
				}
			}
		case "GETNUM":
			if zeroDivisionKnownMetadataCall(c, node, "GETNUM") {
				return IntegerValue, true
			}
		case "ERDNAME":
			if zeroDivisionKnownMetadataCall(c, node, "ERDNAME") {
				return StringValue, true
			}
		}
		value, valid := verifyRoot(c, id)
		return value.Kind, valid && value.Tracked()
	default:
		return UnknownValue, false
	}
}

func zeroDivisionArrayKind(c ExprCertificate, node ExprNode) (ValueKind, bool) {
	if zeroDivisionKnownRANDSelector(c, node) {
		return IntegerValue, true
	}
	if !c.UseVerifierContracts || !zeroDivisionSourceBound(c) {
		return UnknownValue, false
	}
	name, known := c.NamePolicy.Normalize(NameVariables, expressionFactNameWithOwner(c.NamePolicy, node.Symbol, c.FunctionOwner))
	if !known || name == "" {
		return UnknownValue, false
	}
	base, _, qualified := strings.Cut(name, "@")
	if spec, exists := contracts.SystemVariable(base); exists {
		if qualified && !validSystemSlotProof(c, name) {
			return UnknownValue, false
		}
		if c.ArrayDeclarations != nil {
			if declaration, shadowed := c.ArrayDeclarations.LookupArrayDeclaration(base); shadowed {
				fields := strings.Fields(declaration.Source)
				localSize := len(fields) > 0 && (base == "LOCAL" && strings.EqualFold(fields[0], "#LOCALSIZE") ||
					base == "LOCALS" && strings.EqualFold(fields[0], "#LOCALSSIZE"))
				if !localSize || !validSystemSlotProof(c, name) {
					return UnknownValue, false
				}
			}
		}
		available := c.Profile == EngineEmueraEM && spec.EmueraEM || c.Profile == EngineEmuera1824 && spec.Emuera1824 ||
			c.Profile == EngineCommon && spec.EmueraEM && spec.Emuera1824
		count := int(node.Count)
		if !available || spec.Rank == 0 || count != int(spec.Rank) && !(spec.Storage == contracts.VariableCharacter && count == int(spec.Rank)+1) {
			return UnknownValue, false
		}
		if spec.Value == contracts.VariableString {
			return StringValue, true
		}
		return IntegerValue, spec.Value == contracts.VariableInteger
	}
	if c.ArrayDeclarations == nil {
		return UnknownValue, false
	}
	declaration, exists := c.ArrayDeclarations.LookupArrayDeclaration(name)
	if !exists || !arrayDeclarationProofMatches(c, name, declaration) || len(declaration.Dimensions) == 0 {
		return UnknownValue, false
	}
	count, rank := int(node.Count), len(declaration.Dimensions)
	if count != rank && !(declaration.CharacterData && count == rank+1) {
		return UnknownValue, false
	}
	if declaration.StringType {
		return StringValue, true
	}
	return IntegerValue, true
}

func preflightZeroDivisionNode(c ExprCertificate, id uint32, visiting []bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	switch node.Kind {
	case ExprInteger:
		return node.Provenance == LiteralProvenance && node.Value.Constant()
	case ExprString:
		return node.Provenance == LiteralProvenance
	case ExprFact:
		_, valid := replayFact(c, node)
		return valid
	case ExprBinary:
		return validZeroDivisionBinaryOperator(node.Symbol) && zeroDivisionBinaryTypesValid(c, node) &&
			preflightZeroDivisionNode(c, node.Left, visiting) &&
			preflightZeroDivisionNode(c, node.Right, visiting)
	case ExprConditional:
		left, leftKnown := zeroDivisionActualKind(c, node.Right)
		right, rightKnown := zeroDivisionActualKind(c, node.Third)
		condition, conditionKnown := zeroDivisionActualKind(c, node.Left)
		if conditionKnown && condition != IntegerValue || leftKnown && rightKnown && left != right {
			return false
		}
		return preflightZeroDivisionNode(c, node.Left, visiting) &&
			preflightZeroDivisionNode(c, node.Right, visiting) &&
			preflightZeroDivisionNode(c, node.Third, visiting)
	case ExprCall, ExprArray:
		if node.Kind == ExprCall && !validZeroDivisionCallNodeAt(c, id, node) ||
			node.Kind == ExprArray && node.Symbol == "" {
			return false
		}
		children, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		if node.Kind == ExprCall {
			children = evaluatedCallArguments(c, node, children)
		}
		for _, child := range children {
			if !preflightZeroDivisionNode(c, child, visiting) {
				return false
			}
		}
		return true
	case ExprUnary, ExprSubstitution:
		if node.Kind == ExprUnary && !validZeroDivisionUnaryOperator(node.Symbol) {
			return false
		}
		if kind, known := zeroDivisionActualKind(c, node.Left); node.Kind == ExprUnary && known && kind != IntegerValue {
			return false
		}
		return preflightZeroDivisionNode(c, node.Left, visiting)
	default:
		return false
	}
}

func zeroDivisionBinaryTypesValid(c ExprCertificate, node ExprNode) bool {
	left, leftKnown := zeroDivisionActualKind(c, node.Left)
	right, rightKnown := zeroDivisionActualKind(c, node.Right)
	switch node.Symbol {
	case "+", "==", "!=", "<", "<=", ">", ">=":
		return !leftKnown || !rightKnown || left == right
	case "*":
		return !leftKnown || !rightKnown || left == IntegerValue || right == IntegerValue
	default:
		return (!leftKnown || left == IntegerValue) && (!rightKnown || right == IntegerValue)
	}
}

func validZeroDivisionSummaryArity(provided int, summary SummaryCall) bool {
	if provided > summary.Parameters {
		return false
	}
	for index := provided; index < summary.Parameters; index++ {
		if index >= len(summary.Optional) || !summary.Optional[index] ||
			index < len(summary.RefParameters) && summary.RefParameters[index] ||
			index >= len(summary.ParameterDefaults) || summary.ParameterDefaults[index] == "" {
			return false
		}
	}
	return true
}
