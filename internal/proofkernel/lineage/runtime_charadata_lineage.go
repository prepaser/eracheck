package lineage

import (
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func runtimeCharacterNameEqual(left, right string, policy NamePolicy) bool {
	return policy.Equal(NameVariables, left, right)
}

func runtimeCharacterCanonicalFact(fact string, policy NamePolicy) string {
	return canonicalRuntimeFactLineageWithPolicy(fact, policy)
}

func runtimeCharacterCanonicalTarget(source string, policy NamePolicy, syntaxes ...SyntaxPolicy) (string, bool) {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) != 0 {
		syntax = syntaxes[0]
	}
	if !runtimeFactExpressionSyntaxValid(source, syntax) {
		return "", false
	}
	result := ""
	ok := withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceIdentifier && node.kind != sourceArray || node.kind == sourceArray && node.count == 0 {
			return false
		}
		name, valid := policy.Normalize(NameVariables, expression.symbol())
		if !valid || name == "" {
			return false
		}
		result = name
		for index := 0; index < int(node.count); index++ {
			value, exact := runtimeMutationExactInteger(expression.arg(index))
			if !exact {
				return false
			}
			result += ":" + strconv.Itoa(value)
		}
		return true
	})
	return result, ok
}

func VerifyRuntimeCharacterArrayElement(w RuntimeCharacterArrayElementWitness) bool {
	policy := w.CFG.NamePolicy
	if w.OriginNode < 0 || w.UseNode <= w.OriginNode || w.UseNode >= len(w.CFG.Nodes) ||
		!w.Value.Constant() || w.Value.Kind != IntegerValue ||
		!runtimeCertifiesWritableCharacterDataDeclarationWithSyntax(w.Declaration, policy, w.CFG.SyntaxPolicy) {
		return false
	}
	if !sameRuntimeCFGSource(w.CFG, w.CharacterCountAtOrigin.CFG) ||
		!sameRuntimeCFGSource(w.CFG, w.CharacterCountAtUse.CFG) ||
		w.CharacterCountAtOrigin.Node != w.OriginNode || w.CharacterCountAtUse.Node != w.UseNode ||
		w.CharacterCountAtOrigin.Fact != "CHARANUM" || w.CharacterCountAtUse.Fact != "CHARANUM" ||
		!w.CharacterCountAtOrigin.Value.Constant() || !w.CharacterCountAtUse.Value.Constant() ||
		w.CharacterCountAtOrigin.Value.Kind != IntegerValue || w.CharacterCountAtUse.Value.Kind != IntegerValue ||
		w.CharacterCountAtOrigin.Value.Min < 0 || w.CharacterCountAtOrigin.Value != w.CharacterCountAtUse.Value ||
		!VerifyRuntimeFactLineage(w.CharacterCountAtOrigin) || !VerifyRuntimeFactLineage(w.CharacterCountAtUse) {
		return false
	}
	name, indexes, value, _, ok := runtimeCharacterElementAssignment(w.CFG.Nodes[w.OriginNode].Source, policy, w.CFG.SyntaxPolicy)
	if !ok || !runtimeCharacterNameEqual(name, w.Declaration.Name, policy) || value != w.Value ||
		!runtimeCharacterElementBounds(indexes, w.Declaration.Dimensions, w.CharacterCountAtOrigin.Value.Min) ||
		w.Fact != runtimeCharacterArrayFact(name, indexes, policy) {
		return false
	}
	if !runtimeCharacterElementStraightLine(w) {
		return false
	}
	return runtimeCharacterAggregateReads(
		w.CFG.Nodes[w.UseNode].Source, name, indexes, w.Declaration.Dimensions,
		w.CharacterCountAtUse.Value.Min, policy, w.CFG.SyntaxPolicy,
	)
}

func VerifyRuntimeCharacterArrayWritePreservation(
	w RuntimeCharacterArrayWritePreservationWitness,
	fact string,
	incoming Value,
) bool {
	policy := w.CFG.NamePolicy
	if w.Node < 0 || w.Node >= len(w.CFG.Nodes) || w.CFG.Nodes[w.Node].Source != w.Source ||
		!runtimeCertifiesCharacterDataDeclaration(w.Declaration, policy, w.CFG.SyntaxPolicy, true) {
		return false
	}
	name, indexes, ok := runtimeCharacterPreservingWrite(w.Source, w.Declaration.String, policy, w.CFG.SyntaxPolicy)
	if !ok || !runtimeCharacterNameEqual(name, w.Declaration.Name, policy) {
		return false
	}
	canonicalFact := runtimeCharacterCanonicalFact(fact, policy)
	if fact != canonicalFact {
		return false
	}
	fact = canonicalFact
	if fact == "CHARANUM" {
		return incoming.Constant() && incoming.Kind == IntegerValue && incoming.Min >= 0 &&
			runtimeCharacterElementBounds(indexes, w.Declaration.Dimensions, incoming.Min)
	}
	if w.CharacterCount == nil || !sameRuntimeCFGSource(w.CFG, w.CharacterCount.CFG) ||
		w.CharacterCount.Node != w.Node || w.CharacterCount.Fact != "CHARANUM" ||
		!w.CharacterCount.Value.Constant() || w.CharacterCount.Value.Kind != IntegerValue ||
		w.CharacterCount.Value.Min < 0 || !VerifyRuntimeFactLineage(*w.CharacterCount) ||
		!runtimeCharacterElementBounds(indexes, w.Declaration.Dimensions, w.CharacterCount.Value.Min) {
		return false
	}
	written := runtimeCharacterArrayFact(name, indexes, policy)
	factBase, array := runtimeFactArrayBase(fact)
	if fact == "" || fact == written {
		return false
	}
	if !array {
		owner, ok := callSiteFunctionOwner(w.CFG.FunctionIdentity, policy)
		return ok && !policy.Equal(NameVariables, fact, name) && w.CFG.Authority != nil &&
			w.FactShape.ValidFor(owner, fact, policy.Revision(), w.CFG.SyntaxPolicy.Revision(), w.CFG.Profile) &&
			w.FactShape.FunctionIdentity() == w.CFG.FunctionIdentity &&
			w.FactShape.CatalogDigest() == w.CFG.Authority.SourceDigest() &&
			(w.FactShape.IsNumericScalar() || w.FactShape.IsStringScalar())
	}
	if policy.Equal(NameVariables, factBase, name) {
		_, ok := runtimeCharacterFactIndexes(fact, w.Declaration.Name, w.Declaration.Dimensions, w.CharacterCount.Value.Min, policy)
		return ok
	}
	if w.FactDeclaration == nil || !proofsource.CertifiesArrayAggregateDeclaration(*w.FactDeclaration, policy) ||
		w.FactDeclaration.String || !policy.Equal(NameVariables, w.FactDeclaration.Name, factBase) {
		return false
	}
	if w.FactDeclaration.CharacterData {
		if !runtimeCertifiesWritableCharacterDataDeclarationWithSyntax(*w.FactDeclaration, policy, w.CFG.SyntaxPolicy) ||
			policy.Equal(NameVariables, w.Declaration.Name, w.FactDeclaration.Name) {
			return false
		}
		_, ok := runtimeCharacterFactIndexes(fact, w.FactDeclaration.Name, w.FactDeclaration.Dimensions, w.CharacterCount.Value.Min, policy)
		return ok
	}
	return runtimeOrdinaryArrayFactInBounds(fact, *w.FactDeclaration, policy)
}

func runtimeCertifiesWritableCharacterDataDeclaration(declaration proofsource.ArrayDeclarationWitness, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	return runtimeCertifiesWritableCharacterDataDeclarationWithSyntax(declaration, policy, defaultSyntaxPolicy())
}

func runtimeCertifiesWritableCharacterDataDeclarationWithSyntax(declaration proofsource.ArrayDeclarationWitness, policy NamePolicy, syntax SyntaxPolicy) bool {
	return runtimeCertifiesCharacterDataDeclaration(declaration, policy, syntax, false)
}

func runtimeCertifiesCharacterDataDeclaration(declaration proofsource.ArrayDeclarationWitness, policy NamePolicy, syntax SyntaxPolicy, allowString bool) bool {
	if !declaration.CharacterData || declaration.String && !allowString || !proofsource.CertifiesArrayValueDeclaration(declaration, policy) {
		return false
	}
	if !runtimeFactSourceFullWidthAllowed(declaration.Source, syntax.Effective().AllowFullWidthSpace) {
		return false
	}
	parts, ok := sourceSplitTopLevel(strings.TrimSpace(declaration.Source))
	if !ok || len(parts) == 0 {
		return false
	}
	command, rest := sourceCommandWithPolicy(strings.TrimSpace(declaration.Source), syntax)
	if command != "#DIM" && command != "#DIMS" || declaration.String != (command == "#DIMS") || sourceTopLevelEqual(rest) >= 0 {
		return false
	}
	_, declarationHead := sourceCommand(strings.TrimSpace(parts[0]))
	fields := strings.Fields(declarationHead)
	if len(fields) < 2 || !policy.Equal(NameVariables, fields[len(fields)-1], declaration.Name) {
		return false
	}
	seenCharacterData, seenSaveData := false, false
	for _, raw := range fields[:len(fields)-1] {
		switch key(raw) {
		case "CHARADATA":
			if seenCharacterData {
				return false
			}
			seenCharacterData = true
		case "SAVEDATA":
			if seenSaveData {
				return false
			}
			seenSaveData = true
		default:
			return false
		}
	}
	return seenCharacterData
}

func runtimeCharacterFactIndexes(fact, name string, dimensions []int, characterCount int, policies ...NamePolicy) ([]int, bool) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	canonicalFact := runtimeCharacterCanonicalFact(fact, policy)
	if fact != canonicalFact {
		return nil, false
	}
	fact = canonicalFact
	if !strings.HasPrefix(fact, runtimeFactArrayPrefix) {
		return nil, false
	}
	baseAndIndexes := strings.TrimPrefix(fact, runtimeFactArrayPrefix)
	parts := strings.Split(baseAndIndexes, ":")
	if len(parts) != len(dimensions)+2 || !policy.Equal(NameVariables, parts[0], name) {
		return nil, false
	}
	indexes := make([]int, len(parts)-1)
	for index, part := range parts[1:] {
		value, err := strconv.Atoi(part)
		if err != nil || strconv.Itoa(value) != part {
			return nil, false
		}
		indexes[index] = value
	}
	return indexes, runtimeCharacterElementBounds(indexes, dimensions, characterCount)
}

func runtimeOrdinaryArrayFactInBounds(fact string, declaration proofsource.ArrayDeclarationWitness, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	canonicalFact := runtimeCharacterCanonicalFact(fact, policy)
	if fact != canonicalFact {
		return false
	}
	fact = canonicalFact
	if !strings.HasPrefix(fact, runtimeFactArrayPrefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(fact, runtimeFactArrayPrefix), ":")
	if len(parts) != len(declaration.Dimensions)+1 || !policy.Equal(NameVariables, parts[0], declaration.Name) {
		return false
	}
	for index, part := range parts[1:] {
		value, err := strconv.Atoi(part)
		if err != nil || strconv.Itoa(value) != part || value < 0 || value >= declaration.Dimensions[index] {
			return false
		}
	}
	return true
}

func runtimeCharacterArrayWriteFactWithSyntax(source string, declaration proofsource.ArrayDeclarationWitness, characterCount int, policies []NamePolicy, syntaxes []SyntaxPolicy) (string, bool) {
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	name, indexes, _, _, ok := runtimeCharacterElementAssignment(source, policy, syntax)
	if !ok || !policy.Equal(NameVariables, name, declaration.Name) ||
		!runtimeCharacterElementBounds(indexes, declaration.Dimensions, characterCount) {
		return "", false
	}
	return runtimeCharacterArrayFact(name, indexes, policy), true
}

func runtimeCharacterPreservingWrite(source string, stringValue bool, policy NamePolicy, syntax SyntaxPolicy) (string, []int, bool) {
	if !stringValue {
		name, indexes, _, _, ok := runtimeCharacterElementAssignment(source, policy, syntax)
		return name, indexes, ok
	}
	if !runtimeFactSourceSyntaxValid(source, syntax) {
		return "", nil, false
	}
	left, right, operator, ok := summarySourceAssignmentParts(source)
	if !ok {
		return "", nil, false
	}
	switch operator {
	case "=":
		_, ok = runtimelex.PlainFormText(right)
	case "'=":
		ok = withSourceExpressionNamePolicy(right, policy, syntax, func(ref summaryExprRef) bool {
			return ref.valid() && ref.node().kind == sourceString
		})
	default:
		return "", nil, false
	}
	if !ok {
		return "", nil, false
	}
	return runtimeCharacterCoordinates(left, policy, syntax)
}

func runtimeCharacterCoordinates(left string, policy NamePolicy, syntax SyntaxPolicy) (string, []int, bool) {
	var name string
	var indexes []int
	ok := withSourceExpressionNamePolicy(left, policy, syntax, func(target summaryExprRef) bool {
		if !target.valid() || target.node().kind != sourceArray || target.node().count == 0 {
			return false
		}
		var valid bool
		name, valid = policy.Normalize(NameVariables, target.symbol())
		if !valid || name == "" {
			return false
		}
		indexes = make([]int, target.node().count)
		for i := range indexes {
			index, exact := runtimeMutationExactInteger(target.arg(i))
			if !exact {
				return false
			}
			indexes[i] = index
		}
		return true
	})
	return name, indexes, ok
}

func runtimeCharacterElementAssignment(source string, policy NamePolicy, syntax SyntaxPolicy) (string, []int, Value, string, bool) {
	if !runtimeFactSourceSyntaxValid(source, syntax) {
		return "", nil, Unknown(), "", false
	}
	left, right, operator, ok := summarySourceAssignmentParts(source)
	if !ok || operator != "=" {
		return "", nil, Unknown(), "", false
	}
	name, indexes, ok := runtimeCharacterCoordinates(left, policy, syntax)
	if !ok {
		return "", nil, Unknown(), "", false
	}
	var constant Value
	ok = withSourceExpressionNamePolicy(right, policy, syntax, func(expression summaryExprRef) bool {
		if !runtimeLiteralIntegerExpression(expression) {
			return false
		}
		var known bool
		constant, known = evalCompactSourceConstant(expression)
		return known && constant.Constant() && constant.Kind == IntegerValue
	})
	if !ok {
		return "", nil, Unknown(), "", false
	}
	return name, indexes, constant, left, true
}

func runtimeLiteralIntegerExpression(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceInteger {
		return true
	}
	return node.kind == sourceUnary && (expression.symbol() == "+" || expression.symbol() == "-") &&
		runtimeLiteralIntegerExpression(expression.child(node.left))
}

func runtimeCharacterElementBounds(indexes, dimensions []int, characterCount int) bool {
	if characterCount < 0 || len(dimensions) == 0 || len(dimensions) > 2 || len(indexes) != len(dimensions)+1 ||
		indexes[0] < 0 || indexes[0] >= characterCount {
		return false
	}
	for index, dimension := range dimensions {
		if dimension <= 0 || indexes[index+1] < 0 || indexes[index+1] >= dimension {
			return false
		}
	}
	return true
}

func runtimeCharacterArrayFact(name string, indexes []int, policies ...NamePolicy) string {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	name, ok := policy.Normalize(NameVariables, name)
	if !ok || name == "" {
		return ""
	}
	return storage.ArrayFact(name, indexes)
}

func runtimeCharacterElementStraightLine(w RuntimeCharacterArrayElementWitness) bool {
	cfg := runtimeFactConservativeCFG(w.CFG)
	compiled := Compile(cfg)
	if compiled == nil {
		return false
	}
	reachable := compiled.Reachable(nil)
	if w.OriginNode >= len(reachable) || w.UseNode >= len(reachable) ||
		!reachable[w.OriginNode] || !reachable[w.UseNode] {
		return false
	}
	predecessors := make([][]int, len(reachable))
	offsets, targets, _ := compiled.CSR()
	for from := range reachable {
		if !reachable[from] || from >= len(offsets)-1 {
			continue
		}
		for _, raw := range targets[offsets[from]:offsets[from+1]] {
			target := int(raw)
			if target >= 0 && target < len(predecessors) && reachable[target] {
				predecessors[target] = append(predecessors[target], from)
			}
		}
	}
	for node := w.OriginNode; node <= w.UseNode; node++ {
		if node > w.OriginNode && (len(predecessors[node]) != 1 || predecessors[node][0] != node-1) {
			return false
		}
		if node < w.UseNode {
			successors := targets[offsets[node]:offsets[node+1]]
			if len(successors) != 1 || int(successors[0]) != node+1 {
				return false
			}
		}
		if node > w.OriginNode && node < w.UseNode && !runtimeCharacterArraySafeInterveningStatement(
			cfg.Nodes[node].Source, w.Fact, w.Declaration, w.CharacterCountAtOrigin.Value, w.CFG.NamePolicy, w.CFG.SyntaxPolicy,
		) && !runtimeCharacterDisjointWritePreserved(w, node) {
			return false
		}
	}
	return true
}

func runtimeCharacterDisjointWritePreserved(w RuntimeCharacterArrayElementWitness, node int) bool {
	for _, write := range w.DisjointWrites {
		if write.FactDeclaration == nil || !write.FactDeclaration.CharacterData ||
			write.CharacterCount == nil || write.CharacterCount.Value != w.CharacterCountAtOrigin.Value ||
			write.Node != node || write.Source != w.CFG.Nodes[node].Source ||
			write.CFG.NamePolicy.Revision() != w.CFG.NamePolicy.Revision() ||
			write.CFG.SyntaxPolicy.Revision() != w.CFG.SyntaxPolicy.Revision() ||
			!sameRuntimeCFGSource(write.CFG, w.CFG) ||
			!VerifyRuntimeCharacterArrayWritePreservation(write, w.Fact, w.Value) {
			continue
		}
		return true
	}
	return false
}

func runtimeCharacterArraySafeInterveningStatement(
	source, fact string,
	declaration proofsource.ArrayDeclarationWitness,
	characterCount Value,
	policy NamePolicy,
	syntax SyntaxPolicy,
) bool {
	source = strings.TrimSpace(source)
	if source == "" || strings.HasPrefix(source, ";") {
		return true
	}
	written, ok := runtimeCharacterArrayWriteFactWithSyntax(source, declaration, characterCount.Min, []NamePolicy{policy}, []SyntaxPolicy{syntax})
	if !ok {
		return false
	}
	canonicalFact := runtimeCharacterCanonicalFact(fact, policy)
	if fact != canonicalFact {
		return false
	}
	fact = canonicalFact
	factBase, array := runtimeFactArrayBase(fact)
	return array && policy.Equal(NameVariables, factBase, declaration.Name) && fact != written
}

func runtimeCharacterAggregateReads(source, name string, indexes, dimensions []int, characterCount int, policy NamePolicy, syntax SyntaxPolicy) bool {
	expressions, ok := runtimeCharacterAggregateExpressions(source, policy, syntax)
	if !ok {
		return false
	}
	var calls []summaryExprRef
	for _, expression := range expressions {
		runtimeSourceExpressionCalls(expression, &calls)
	}
	if len(calls) != 1 {
		return false
	}
	call := calls[0]
	kind, axis, ok := runtimeCharacterAggregateOperation(call.symbol())
	if !ok {
		return false
	}
	if axis == runtimeCharacterAggregateLastAxis && kind != runtimeCharacterAggregateSum && len(dimensions) != 1 {
		return false
	}
	node := call.node()
	if node.count != 3 {
		return false
	}
	array := call.arg(0)
	if !array.valid() || array.node().kind != sourceArray || !policy.Equal(NameVariables, array.symbol(), name) {
		return false
	}
	selectors := make([]int, int(array.node().count))
	for index := range selectors {
		value, exact := runtimeMutationExactInteger(array.arg(index))
		if !exact {
			return false
		}
		selectors[index] = value
	}
	start, startOK := runtimeMutationExactInteger(call.arg(1))
	end, endOK := runtimeMutationExactInteger(call.arg(2))
	if !startOK || !endOK || start < 0 || end <= start {
		return false
	}
	if axis == runtimeCharacterAggregateCharacterAxis {
		if len(dimensions) != 1 || len(selectors) != len(dimensions)+1 || indexes[0] < start || indexes[0] >= end ||
			len(indexes) != len(dimensions)+1 || end > characterCount {
			return false
		}
		for dimension := range dimensions {
			if selectors[dimension+1] != indexes[dimension+1] {
				return false
			}
		}
		return true
	}
	if len(selectors) != len(dimensions) || len(indexes) != len(dimensions)+1 ||
		selectors[0] != indexes[0] || indexes[len(indexes)-1] < start || indexes[len(indexes)-1] >= end ||
		end > dimensions[len(dimensions)-1] {
		return false
	}
	for dimension := 0; dimension+1 < len(dimensions); dimension++ {
		if selectors[dimension+1] != indexes[dimension+1] {
			return false
		}
	}
	return true
}

const (
	runtimeCharacterAggregateSum = iota + 1
	runtimeCharacterAggregateMax
	runtimeCharacterAggregateMin
)

const (
	runtimeCharacterAggregateLastAxis = iota + 1
	runtimeCharacterAggregateCharacterAxis
)

func runtimeCharacterAggregateOperation(name string) (int, int, bool) {
	switch key(name) {
	case "SUMARRAY", "SUMCARRAY":
		if key(name) == "SUMCARRAY" {
			return runtimeCharacterAggregateSum, runtimeCharacterAggregateCharacterAxis, true
		}
		return runtimeCharacterAggregateSum, runtimeCharacterAggregateLastAxis, true
	case "MAXARRAY", "MAXCARRAY":
		if key(name) == "MAXCARRAY" {
			return runtimeCharacterAggregateMax, runtimeCharacterAggregateCharacterAxis, true
		}
		return runtimeCharacterAggregateMax, runtimeCharacterAggregateLastAxis, true
	case "MINARRAY", "MINCARRAY":
		if key(name) == "MINCARRAY" {
			return runtimeCharacterAggregateMin, runtimeCharacterAggregateCharacterAxis, true
		}
		return runtimeCharacterAggregateMin, runtimeCharacterAggregateLastAxis, true
	default:
		return 0, 0, false
	}
}

func runtimeCharacterAggregateExpressions(source string, policy NamePolicy, syntax SyntaxPolicy) ([]summaryExprRef, bool) {
	left, right, operator, assignment := summarySourceAssignmentParts(source)
	if assignment && (operator != "=" && operator != "'=") {
		return nil, false
	}
	parts := []string{source}
	if assignment {
		parts = []string{left, right}
	} else if command, operands := sourceCommandWithPolicy(source, syntax); operands != "" && command != source {
		parts, _ = sourceSplitTopLevel(operands)
	}
	expressions := make([]summaryExprRef, 0, len(parts))
	for _, part := range parts {
		var expression summaryExprRef
		if !withSourceExpressionNamePolicy(strings.TrimSpace(part), policy, syntax, func(parsed summaryExprRef) bool {
			expression = parsed
			return true
		}) || !expression.valid() {
			return nil, false
		}
		expressions = append(expressions, expression)
	}
	return expressions, true
}

func verifyRuntimeCharacterArrayElementOuter(outer RuntimeFactWitness, w RuntimeCharacterArrayElementWitness) bool {
	if !VerifyRuntimeCharacterArrayElement(w) || w.OriginNode < 0 || w.OriginNode >= len(w.CFG.Nodes) {
		return false
	}
	policy := w.CFG.NamePolicy
	name, _, value, target, ok := runtimeCharacterElementAssignment(w.CFG.Nodes[w.OriginNode].Source, policy, w.CFG.SyntaxPolicy)
	canonicalOuterTarget, outerOK := runtimeCharacterCanonicalTarget(outer.Target, policy, w.CFG.SyntaxPolicy)
	canonicalSourceTarget, sourceOK := runtimeCharacterCanonicalTarget(target, policy, w.CFG.SyntaxPolicy)
	return ok && outer.Source == w.CFG.Nodes[w.OriginNode].Source &&
		outer.Fact == w.Fact && runtimeCharacterCanonicalFact(w.Fact, policy) == w.Fact &&
		outer.Value == w.Value && outer.Value == value && outerOK && sourceOK &&
		canonicalOuterTarget == canonicalSourceTarget && policy.Equal(NameVariables, name, w.Declaration.Name)
}
