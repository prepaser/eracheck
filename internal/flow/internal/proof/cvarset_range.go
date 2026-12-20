package proof

import (
	"fmt"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (c abstractCheckContext) CheckCVarSetCharacterRange(at int, node flowcfg.Node, state flowstate.Reader) {
	ir := flowcfg.CfgNodeIR(node)
	statement := model.StatementID(ir.Index())
	args := ir.CachedOperands().Slice()
	if len(args) < 4 || !verifiedNodeReachable(c.verifyReachable, at) ||
		statementParseFailed(c.result, statement) || !c.commandTypeAdmission(node, state) || !c.commandRuntimeAdmission(node, state) {
		return
	}
	rank, character := floweval.CharacterReferenceRank(args[0], state)
	if !character || rank > 1 {
		return
	}
	declarations := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	for _, arg := range args {
		if !arg.Parsed {
			return
		}
		ref := flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, arg.Source(), declarations, c.functionName)
		if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) {
			return
		}
	}
	args = args[:min(len(args), 5)]
	target, _ := args[0].Node()
	if int(target.Count) > rank+1 {
		return
	}
	sequential := cloneSequentialDiagnosticState(state)
	for _, selector := range args[0].Arena.ArgSpan(target.Left, target.Count) {
		arg := args[0].Subexpression(selector)
		value, complete := c.verifiedSequentialOperand(at, statement, arg, sequential)
		if (!complete || !value.Known()) && !c.numericOperandCompletes(at, node, arg, sequential) {
			return
		}
	}
	indexValue, complete := c.verifiedSequentialOperand(at, statement, args[1], sequential)
	if (!complete || !indexValue.Known() && indexValue.Kind != flowvalue.StringValue) &&
		!c.numericOperandCompletes(at, node, args[1], sequential) {
		return
	}
	if rank == 1 && indexValue.Kind == flowvalue.StringValue {
		index, _ := args[1].Node()
		if index.Kind != model.ExprName && index.Kind != model.ExprArray {
			exists, known := c.cvarsetKey(args[0], indexValue.Text)
			if !known || !exists {
				return
			}
		}
	}
	count, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	limit := -1
	if count.IsConstant() && count.Min >= 0 && c.FactLineage().VerifyOrigin(at, "CHARANUM", count) {
		limit = count.Min
	}
	for index := 3; index < len(args); index++ {
		arg := args[index]
		before := cloneSequentialDiagnosticState(sequential)
		value, complete := c.verifiedSequentialOperand(at, statement, arg, sequential)
		if !complete || !value.IsConstant() {
			return
		}
		bound := int(int32(value.Min))
		if bound >= 0 && limit < 0 {
			// Without the count a nonnegative start need not complete.
			return
		}
		if !invalidCVarSetBound(bound, limit, index == 4) {
			continue
		}
		// Literal negative bounds retain their existing semantic diagnostics.
		if literal, ok := flowir.EvalOperandConst(arg, nil); ok && int32(literal) < 0 {
			return
		}
		for _, checkIndex := range runtimeCheckIndexes(c.result, statement) {
			check := c.result.RuntimeChecks[checkIndex]
			if check.ArgumentGuard == model.ArgumentGuardArrayCommand && check.GuardBuiltin == "CVARSET" &&
				check.GuardOperands.Index == index && !check.Suppressed && !check.Unreachable {
				return
			}
		}
		message := fmt.Sprintf("CVARSET argument %d outside the character range", index+1)
		facts := flowvalue.AbstractProofFacts(value)
		if limit >= 0 {
			message = fmt.Sprintf("CVARSET argument %d is outside character count %d", index+1, limit)
			facts = append(facts, fmt.Sprintf("CHARANUM is exactly %d", limit))
		}
		c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofCharacterFailure)
		addSemanticProofClaim(c.result, node.Location(), proofClaim{
			kind: flowreport.ProofCharacterFailure, value: value, limit: limit, character: characterBoundsProof{end: index == 4, narrow: true},
			expression: flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}, expressionSource: arg.Source(),
			state: before, summaryOwner: c.functionName, summaryDeclarations: declarations,
			statement: statement, severity: flowreport.Error, code: "ERA156", message: message,
			proofKind: flowvalue.AbstractInterpretationProof, facts: facts,
		})
		return
	}
}

type cvarsetFailureKind uint8

const (
	cvarsetNoFailure cvarsetFailureKind = iota
	cvarsetOperandFailure
	cvarsetSelectorBounds
	cvarsetIndexBounds
	cvarsetUnknownKey
)

type cvarsetFailure struct {
	kind        cvarsetFailureKind
	name        string
	index, size int
}

func (cvarsetFailure) verifiedExecutionFailure() {}

func (c abstractCheckContext) cvarsetFault(at int, node flowcfg.Node, state flowstate.Reader) cvarsetFailure {
	if c.runtimeProof == nil || node.Command() != "CVARSET" || !c.commandTypeAdmission(node, state) {
		return cvarsetFailure{}
	}
	ir := flowcfg.CfgNodeIR(node)
	args := cfgNodeAllOperands(node)
	if len(args) == 0 {
		return cvarsetFailure{}
	}
	statement := model.StatementID(ir.Index())
	if !c.cvarsetConstructionValid(statement, args, state) {
		if len(args) < 2 {
			return cvarsetFailure{}
		}
		isString, known := c.cvarsetIndexStringType(args[1], state)
		if !known || !isString || !c.cvarsetUnknownStringCompletes(at, node, args[1], state) ||
			!c.cvarsetConstructionValid(statement, append(append([]flowir.OperandIR(nil), args[:1]...), args[2:]...), state) {
			return cvarsetFailure{}
		}
	}
	args = args[:min(len(args), 5)]
	if len(args) < 3 {
		arena := flowir.NewExprArena()
		arena.NamePolicy = c.namePolicy
		if len(args) == 1 {
			args = append(args, flowir.NewOperandIRIn(arena, "0"))
		}
		fill := "0"
		if isString, known := c.operandStringType(args[0], state); known && isString {
			fill = `""`
		}
		args = append(args, flowir.NewOperandIRIn(arena, fill))
	}
	target, ok := args[0].Node()
	rank, character := floweval.CharacterReferenceRank(args[0], state)
	if !ok || !character || rank != 1 || target.Kind != model.ExprName && target.Kind != model.ExprArray || int(target.Count) > rank+1 {
		return cvarsetFailure{}
	}
	if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, args[0].Arena.SymbolValue(target.Symbol())); found && shape.IsConstant() {
		return cvarsetFailure{}
	}
	if key, literal := literalCVarSetKey(args[1]); literal {
		exists, known := c.cvarsetKey(args[0], key)
		if known && !exists {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
		if !known {
			return cvarsetFailure{}
		}
	}
	if !c.commandRuntimeAdmission(node, state) {
		targetString, targetKnown := c.operandStringType(args[0], state)
		fillString, fillKnown := c.operandStringType(args[2], state)
		if targetKnown && fillKnown && targetString != fillString {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
		return cvarsetFailure{}
	}
	if target.Kind == model.ExprName && len(args) == 3 {
		index, indexParsed := args[1].Node()
		fill, fillParsed := args[2].Node()
		if indexParsed && (index.Kind == model.ExprName || index.Kind == model.ExprInteger) && fillParsed && fill.Kind == model.ExprInteger {
			preview := floweval.EvalAbstractRuntimeReaderID(args[1].Arena, args[1].Expression, state, c.runtimeProof, statement)
			if preview.Known() && preview.Min >= 0 {
				name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, args[0].Arena.SymbolValue(target.Symbol()))
				if dimension, known := c.characterArrayDimension(name); known && preview.Max < dimension {
					return cvarsetFailure{}
				}
			}
		}
	}
	current := cloneSequentialDiagnosticState(state)
	for _, id := range args[0].Arena.ArgSpan(target.Left, target.Count) {
		operand := args[0].Subexpression(id)
		if c.ordinaryZeroOperand(at, node, operand, current) {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
		if c.reachedNestedFault(at, node, operand, current, func(reached flowir.OperandIR) bool {
			return c.printOperandInvalidArray(at, node, reached, current)
		}) {
			return cvarsetFailure{kind: cvarsetSelectorBounds}
		}
		if _, complete := c.verifiedSequentialOperand(at, statement, operand, current); !complete {
			return cvarsetFailure{}
		}
	}
	if c.ordinaryZeroOperand(at, node, args[1], current) {
		return cvarsetFailure{kind: cvarsetOperandFailure}
	}
	index, indexKnown := c.verifiedSequentialOperand(at, statement, args[1], current)
	unknownMissingKey := false
	if !indexKnown || index.Kind != flowvalue.StringValue && !index.Known() {
		table, known := c.cvarsetKeyTable(args[0])
		isString, stringKnown := c.cvarsetIndexStringType(args[1], current)
		unknownMissingKey = known && isString && stringKnown && (table == "" || c.runtimeProof.CharacterKeysEmpty(table)) &&
			c.cvarsetUnknownStringCompletes(at, node, args[1], current)
		if !unknownMissingKey {
			return cvarsetFailure{}
		}
	}
	count, countKnown := c.verifiedCharacterCount(at, state)
	if !countKnown && len(args) > 3 {
		return cvarsetFailure{}
	}
	for position := 3; position < len(args); position++ {
		if c.ordinaryZeroOperand(at, node, args[position], current) {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
		value, complete := c.verifiedSequentialOperand(at, statement, args[position], current)
		if !complete || !value.IsConstant() {
			return cvarsetFailure{}
		}
		if invalidCVarSetBound(int(int32(value.Min)), count.Min, position == 4) {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
	}
	if unknownMissingKey {
		return cvarsetFailure{kind: cvarsetUnknownKey}
	}
	if index.Kind == flowvalue.StringValue {
		value, exists, known := c.cvarsetKeyIndex(args[0], index.Text)
		if !known {
			return cvarsetFailure{}
		}
		if !exists {
			return cvarsetFailure{kind: cvarsetOperandFailure}
		}
		index = flowvalue.Constant(value)
	}
	if c.ordinaryZeroOperand(at, node, args[2], current) {
		return cvarsetFailure{kind: cvarsetOperandFailure}
	}
	if _, complete := c.verifiedSequentialOperand(at, statement, args[2], current); !complete || !index.IsConstant() {
		return cvarsetFailure{}
	}
	if !countKnown || count.Min == 0 {
		return cvarsetFailure{}
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, args[0].Arena.SymbolValue(target.Symbol()))
	dimension, ok := c.characterArrayDimension(name)
	if !ok || index.Min >= 0 && index.Min < dimension {
		return cvarsetFailure{}
	}
	return cvarsetFailure{kind: cvarsetIndexBounds, name: name, index: index.Min, size: dimension}
}

func (c abstractCheckContext) characterArrayDimension(name string) (int, bool) {
	if declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name); found {
		if declaration.CharacterData && len(declaration.Dimensions) == 1 && proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
			return declaration.Dimensions[0], true
		}
		return 0, false
	}
	if dimensions, known := c.runtimeProof.VariableSizeCatalog.Dimensions(name, c.namePolicy); known {
		if len(dimensions) != 1 || !pkclaims.CertifiesGeneratedArrayIndexDeclaration(name, 0, dimensions[0], c.namePolicy, c.runtimeProof.VariableSizeCatalog) {
			return 0, false
		}
		return dimensions[0], true
	}
	if _, builtin := contracts.SystemVariable(name); !builtin || !c.runtimeProof.UsesDefaultVariableSize(name) {
		return 0, false
	}
	table := name
	switch name {
	case "MAXBASE", "DOWNBASE":
		table = "BASE"
	case "PALAM", "JUEL", "GOTJUEL", "CUP", "CDOWN":
		table = "PALAM"
	case "NOWEX":
		table = "EX"
	}
	if !c.runtimeProof.UsesDefaultVariableSize(table + "NAME") {
		return 0, false
	}
	switch name {
	case "CFLAG", "TALENT":
		return 1000, true
	case "JUEL", "GOTJUEL":
		return 200, true
	default:
		return 100, true
	}
}

func invalidCVarSetBound(bound, count int, end bool) bool {
	return bound < 0 || count >= 0 && (bound > count || bound == count && !end)
}

func (c abstractCheckContext) characterUnusedSelector(at int, node flowcfg.Node, operand flowir.OperandIR, array model.ExprNode, index model.ExprID, state, incoming flowstate.Reader) bool {
	if node.Command() == "CVARSET" {
		target, ok := flowcfg.CfgNodeIR(node).CachedOperands().At(0)
		root, parsed := target.Node()
		return ok && parsed && target.Arena == operand.Arena && target.Expression == operand.Expression && root == array
	}
	if !operand.Parsed || operand.Arena == nil || !strings.Contains(strings.ToUpper(operand.Source()), "SUMCARRAY") {
		return false
	}
	count, known := c.verifiedCharacterCount(at, state)
	if !known {
		return false
	}
	skipped := false
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		if skipped || flowir.Key(operand.Arena.SymbolValue(call.Symbol())) != "SUMCARRAY" || call.Count != 3 ||
			!floweval.BuiltinAvailableInState("SUMCARRAY", state) || flowcertificate.AbstractBuiltinShadowed(state, "SUMCARRAY") {
			return
		}
		args := operand.Arena.ArgSpan(call.Left, call.Count)
		if len(args) != 3 || !operand.Arena.Contains(args[0]) || operand.Arena.NodeAt(args[0]) != array {
			return
		}
		if _, character := floweval.CharacterReferenceRank(operand.Subexpression(args[0]), state); !character {
			return
		}
		matched := false
		for _, selector := range operand.Arena.ArgSpan(array.Left, array.Count) {
			matched = matched || selector == index
		}
		if !matched {
			return
		}
		current := state
		if root, ok := operand.Node(); ok && root == call {
			current = incoming
		}
		sequential := cloneSequentialDiagnosticState(current)
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		bounds := [2]int{}
		for i, id := range args[1:] {
			value, complete := c.verifiedSequentialOperand(at, statement, operand.Subexpression(id), sequential)
			if !complete || !value.IsConstant() {
				return
			}
			bounds[i] = int(value.Min)
		}
		skipped = invalidCVarSetBound(bounds[0], count.Min, false) || invalidCVarSetBound(bounds[1], count.Min, true) || bounds[0] >= bounds[1]
	})
	return skipped
}

func (c abstractCheckContext) characterAggregateElementFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall || call.Count != 3 || c.runtimeProof == nil ||
		flowir.Key(operand.Arena.SymbolValue(call.Symbol())) != "SUMCARRAY" ||
		!floweval.BuiltinAvailableInState("SUMCARRAY", state) || flowcertificate.AbstractBuiltinShadowed(state, "SUMCARRAY") ||
		!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
		return false
	}
	args := operand.Arena.ArgSpan(call.Left, call.Count)
	target, ok := operand.Subexpression(args[0]).Node()
	rank, character := floweval.CharacterReferenceRank(operand.Subexpression(args[0]), state)
	if !ok || !character || rank != 1 || target.Kind != model.ExprArray || target.Count < 1 || target.Count > 2 {
		return false
	}
	count, known := c.verifiedCharacterCount(at, state)
	if !known {
		return false
	}
	current := cloneSequentialDiagnosticState(state)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	updated := make(map[string]flowvalue.Value)
	var bounds [2]int
	for i, id := range args[1:] {
		value, complete := c.verifiedCharacterAggregateOperand(at, statement, operand.Subexpression(id), current, updated)
		if !complete || !value.IsConstant() {
			return false
		}
		bounds[i] = value.Min
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(target.Symbol()))
	dimension, known := c.characterArrayDimension(name)
	if !known {
		return false
	}
	selectors := operand.Arena.ArgSpan(target.Left, target.Count)
	values := make([]flowvalue.Value, len(selectors))
	for i, id := range selectors {
		selector := operand.Subexpression(id)
		if c.ordinaryZeroOperand(at, node, selector, current) || c.printOperandInvalidArray(at, node, selector, current) {
			return true
		}
		value, complete := c.verifiedCharacterAggregateOperand(at, statement, selector, current, updated)
		if !complete || !value.Known() {
			return false
		}
		values[i] = value
	}
	if invalidCVarSetBound(bounds[0], count.Min, false) || invalidCVarSetBound(bounds[1], count.Min, true) {
		return true
	}
	if bounds[0] >= bounds[1] {
		return false
	}
	value := values[len(values)-1]
	return value.Max < 0 || value.Min >= dimension
}

func (c abstractCheckContext) verifiedCharacterAggregateOperand(at int, statement model.StatementID, operand flowir.OperandIR, state *sequentialDiagnosticState, updated map[string]flowvalue.Value) (flowvalue.Value, bool) {
	root, ok := operand.Node()
	if !ok {
		return flowvalue.Unknown(), false
	}
	if root.Kind == model.ExprName {
		name := flowcertificate.ScopedVariableName(state, c.namePolicy, operand.Arena.SymbolValue(root.Symbol()))
		if expected, found := updated[name]; found {
			value, known := flowstate.LookupAbstractWriteFact(state, name)
			return value, known && flowvalue.SameProofValue(value, expected)
		}
	}
	if root.Kind == model.ExprBinary && (operand.Arena.SymbolValue(root.Symbol()) == "+" || operand.Arena.SymbolValue(root.Symbol()) == "-") &&
		floweval.ExpressionHasStateMutation(operand.Arena, root.Left) && !floweval.ExpressionHasStateMutation(operand.Arena, root.Right) {
		left, leftOK := c.verifiedCharacterAggregateOperand(at, statement, operand.Subexpression(root.Left), state, updated)
		right, rightOK := c.verifiedCharacterAggregateOperand(at, statement, operand.Subexpression(root.Right), state, updated)
		if !leftOK || !rightOK || !left.IsConstant() || !right.IsConstant() {
			return flowvalue.Unknown(), false
		}
		var result int
		if operand.Arena.SymbolValue(root.Symbol()) == "+" {
			result, ok = flowir.AddChecked(left.Min, right.Min)
		} else {
			result, ok = flowir.SubChecked(left.Min, right.Min)
		}
		return flowvalue.Constant(result), ok
	}
	value, valid := c.verifiedSequentialOperand(at, statement, operand, state)
	if !valid || root.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operand.Arena.SymbolValue(root.Symbol())) {
		return value, valid
	}
	target := operand.Arena.NodeAt(root.Left)
	if target.Kind != model.ExprName {
		return flowvalue.Unknown(), false
	}
	name := flowcertificate.ScopedVariableName(state, c.namePolicy, operand.Arena.SymbolValue(target.Symbol()))
	valueAfter, known := flowstate.LookupAbstractWriteFact(state, name)
	if !known {
		return flowvalue.Unknown(), false
	}
	updated[name] = valueAfter
	return value, true
}

func (c abstractCheckContext) numericOperandCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
		!c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
		return false
	}
	certificate := c.printOperandCertificate(node, operand, state)
	kind, known := pkexpr.ZeroDivisionActualKind(certificate, certificate.Root)
	return known && kind == pkexpr.IntegerValue &&
		pkexpr.CertifiesExpressionConstruction(certificate) && pkexpr.CertificatePrefixCompletes(certificate, certificate.Root)
}

type characterCountProof struct {
	at       int
	revision uint64
	value    flowvalue.Value
	valid    bool
}

func (c abstractCheckContext) verifiedCharacterCount(at int, state flowstate.Reader) (flowvalue.Value, bool) {
	count, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	if !count.IsConstant() || count.Min < 0 {
		return count, false
	}
	if sequential, ok := state.(*sequentialDiagnosticState); ok {
		cached := sequential.characterCount
		if cached != nil && cached.at == at && cached.revision == sequential.revision && flowvalue.SameProofValue(cached.value, count) {
			return count, cached.valid
		}
		valid := c.FactLineage().VerifyOrigin(at, "CHARANUM", count)
		sequential.characterCount = &characterCountProof{at: at, revision: sequential.revision, value: count, valid: valid}
		return count, valid
	}
	return count, c.FactLineage().VerifyOrigin(at, "CHARANUM", count)
}

type characterAggregateProof struct {
	at        int
	revision  uint64
	canonical string
	outcome   characterAggregateRange
}

type characterAggregateRange struct {
	name         string
	count, value flowvalue.Value
	argument     int
	source       model.ExprID
	before       flowstate.Reader
}

func isCharacterAggregate(name string) bool {
	switch name {
	case "MAXCARRAY", "MINCARRAY", "SUMCARRAY":
		return true
	}
	return false
}

func (c abstractCheckContext) checkCharacterExtremaOperand(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	count, _ := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	if !count.IsConstant() || count.Min < 0 {
		return false
	}
	present := false
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		present = present || isCharacterAggregate(flowir.Key(operand.Arena.SymbolValue(call.Symbol())))
	})
	if !present || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	var walk func(flowir.OperandIR, flowstate.Reader) bool
	walk = func(part flowir.OperandIR, before flowstate.Reader) bool {
		current, ok := part.Node()
		if !ok {
			return false
		}
		if outcome, known := c.characterAggregateRange(at, node, part, before); known {
			if outcome.argument == 0 {
				return false
			}
			if outcome.source != 0 {
				bound := part.Subexpression(outcome.source)
				if literal, ok := flowir.EvalOperandConst(bound, nil); ok && literal < 0 {
					return true
				}
			}
			argument := "default start"
			source := ""
			if outcome.source != 0 {
				argument = fmt.Sprintf("argument %d", outcome.argument+1)
				source = flowir.ExpressionSourceID(part.Arena, outcome.source)
			}
			return addSemanticProofClaim(c.result, node.Location(), proofClaim{
				kind: flowreport.ProofCharacterFailure, value: outcome.value, limit: outcome.count.Min,
				expression: flowir.ExprRef{Arena: part.Arena, ID: outcome.source}, expressionSource: source,
				evaluation: flowir.ExprRef{Arena: part.Arena, ID: part.Expression}, evaluationSource: part.Source(),
				character: characterBoundsProof{method: outcome.name, argument: outcome.argument, end: outcome.argument == 2},
				state:     outcome.before, summaryOwner: c.functionName, statement: statement,
				summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement},
				severity:            flowreport.Error, code: "ERA156",
				message:   fmt.Sprintf("%s %s is outside character count %d", outcome.name, argument, outcome.count.Min),
				proofKind: flowvalue.AbstractInterpretationProof, facts: append(flowvalue.AbstractProofFacts(outcome.value), fmt.Sprintf("CHARANUM is exactly %d", outcome.count.Min)),
			})
		}
		switch current.Kind {
		case model.ExprUnary:
			return walk(part.Subexpression(current.Left), before)
		case model.ExprBinary, model.ExprConditional:
			first, second := current.Left, current.Right
			op := part.Arena.SymbolValue(current.Symbol())
			divisorFirst := current.Kind == model.ExprBinary && (op == "/" || op == "%")
			if divisorFirst {
				first, second = second, first
			}
			prefix := part.Subexpression(first)
			if walk(prefix, before) {
				return true
			}
			next := cloneSequentialDiagnosticState(before)
			value, complete := c.verifiedSequentialOperand(at, statement, prefix, next)
			if !complete {
				outcome, known := c.characterAggregateRange(at, node, prefix, before)
				if !known || outcome.argument != 0 {
					return false
				}
			}
			if current.Kind == model.ExprConditional {
				if !value.IsConstant() {
					return false
				}
				if value.Min == 0 {
					second = current.Third
				}
			} else if divisorFirst {
				if !value.Known() || value.Min <= 0 && value.Max >= 0 {
					return false
				}
			} else if contracts.BinaryFor(op).Lazy {
				if !value.IsConstant() {
					return false
				}
				if _, skipped := floweval.AbstractShortCircuitValue(value, op); skipped {
					return false
				}
			}
			return walk(part.Subexpression(second), next)
		case model.ExprCall, model.ExprArray:
			ids := part.Arena.ArgSpan(current.Left, current.Count)
			if current.Kind == model.ExprCall {
				name := flowir.Key(part.Arena.SymbolValue(current.Symbol()))
				if isCharacterAggregate(name) || floweval.ExpressionHasStateMutation(part.Arena, part.Expression) {
					return false
				}
				ids = runtimeCheckCallArgumentIDs(part.Arena, current, before)
			}
			next := cloneSequentialDiagnosticState(before)
			for _, id := range ids {
				arg := part.Subexpression(id)
				if walk(arg, next) {
					return true
				}
				if _, complete := c.verifiedSequentialOperand(at, statement, arg, next); !complete {
					return false
				}
			}
		}
		return false
	}
	return walk(operand, state)
}

func (c abstractCheckContext) characterAggregateRange(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) (characterAggregateRange, bool) {
	ir := flowcfg.CfgNodeIR(node)
	call, parsed := operand.Node()
	if !parsed || call.Kind != model.ExprCall || call.Count < 1 || call.Count > 3 || c.runtimeProof == nil {
		return characterAggregateRange{}, false
	}
	name := flowir.Key(operand.Arena.SymbolValue(call.Symbol()))
	if !isCharacterAggregate(name) ||
		!floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
		return characterAggregateRange{}, false
	}
	args := operand.Arena.ArgSpan(call.Left, call.Count)
	if len(args) != int(call.Count) || !operand.Arena.Contains(args[0]) {
		return characterAggregateRange{}, false
	}
	target := operand.Arena.NodeAt(args[0])
	sequential, cacheable := state.(*sequentialDiagnosticState)
	cacheable = cacheable && target.Kind == model.ExprName && len(args) == 3 &&
		operand.Arena.NodeAt(args[1]).Kind == model.ExprInteger && operand.Arena.NodeAt(args[2]).Kind == model.ExprInteger
	canonical := ""
	if cacheable {
		canonical = flowir.ExpressionSourceID(operand.Arena, operand.Expression)
		if cached, found := sequential.characterAggregates[operand.Source()]; found && cached.at == at && cached.revision == sequential.revision && cached.canonical == canonical {
			return cached.outcome, true
		}
	}
	count, valid := c.verifiedCharacterCount(at, state)
	if !valid {
		return characterAggregateRange{}, false
	}
	if target.Kind != model.ExprName && target.Kind != model.ExprArray || target.Count > 3 {
		return characterAggregateRange{}, false
	}
	base := flowcertificate.ScopedVariableName(state, ir.NamePolicy(), operand.Arena.SymbolValue(target.Symbol()))
	rank, declared := flowstate.DeclaredCharacterArrayRank(state, base)
	dimension := 0
	if declared && rank == 1 {
		declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, base)
		if !ok || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) ||
			!declaration.CharacterData || len(declaration.Dimensions) != 1 {
			return characterAggregateRange{}, false
		}
		dimension = declaration.Dimensions[0]
	} else if rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, c.namePolicy); character && rank == 1 {
		spec, valid := contracts.SystemVariable(base)
		if !valid || spec.Value != contracts.VariableInteger {
			return characterAggregateRange{}, false
		}
		dimension, _ = c.characterArrayDimension(base)
	}
	if dimension <= 0 && name == "SUMCARRAY" && floweval.ResourceContractEngine(state) == "emuera-1824" {
		spec, ok := contracts.SystemVariable(base)
		if ok && spec.Emuera1824 && spec.Storage == contracts.VariableCharacter && spec.Value == contracts.VariableInteger && spec.Rank == 0 {
			dimension = 1
		}
	}
	emptyRankTwo := declared && rank == 2 && name == "SUMCARRAY"
	if emptyRankTwo {
		declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, base)
		if !ok || !declaration.CharacterData || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
			return characterAggregateRange{}, false
		}
	}
	if dimension <= 0 && !emptyRankTwo {
		return characterAggregateRange{}, false
	}
	statement := model.StatementID(ir.Index())
	current := cloneSequentialDiagnosticState(state)
	bounds := [2]flowvalue.Value{flowvalue.Constant(0), count}
	boundStates := [2]flowstate.Reader{state, state}
	for i, id := range args[1:] {
		if id == 0 {
			continue
		}
		boundStates[i] = cloneSequentialDiagnosticState(current)
		value, ok := c.verifiedSequentialOperand(at, statement, operand.Subexpression(id), current)
		if !ok || !value.IsConstant() {
			return characterAggregateRange{}, false
		}
		bounds[i] = value
	}
	outcome := characterAggregateRange{name: name, count: count}
	for i, bound := range bounds {
		if invalidCVarSetBound(bound.Min, count.Min, i == 1) {
			outcome.argument, outcome.value, outcome.before = i+1, bound, boundStates[i]
			if outcome.argument < len(args) {
				outcome.source = args[outcome.argument]
			}
			break
		}
	}
	empty := name == "SUMCARRAY" && bounds[0].Min >= bounds[1].Min
	if outcome.argument == 0 && (dimension <= 0 && !empty || emptyRankTwo && !empty) {
		return characterAggregateRange{}, false
	}
	for index, id := range operand.Arena.ArgSpan(target.Left, target.Count) {
		value, ok := c.verifiedSequentialOperand(at, statement, operand.Subexpression(id), current)
		characterSelector := index == 0 && (target.Count == 2 && !emptyRankTwo || target.Count == 3 && emptyRankTwo || dimension == 1 && rank == 0)
		if !ok || !value.Known() || outcome.argument == 0 && !empty && !characterSelector && !emptyRankTwo && (value.Min < 0 || value.Max >= dimension) {
			return characterAggregateRange{}, false
		}
	}
	if cacheable && outcome.argument == 0 {
		if sequential.characterAggregates == nil {
			sequential.characterAggregates = make(map[string]characterAggregateProof)
		}
		sequential.characterAggregates[operand.Source()] = characterAggregateProof{at: at, revision: sequential.revision, canonical: canonical, outcome: outcome}
	}
	return outcome, true
}
