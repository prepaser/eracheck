package engine

import (
	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type summarySourceOperationKind uint8

const (
	summarySourceInvalid summarySourceOperationKind = iota
	summarySourceAssignmentOperation
	summarySourceCommandOperation
)

type summarySourceTargetKind uint8

const (
	summarySourceUnknownTarget summarySourceTargetKind = iota
	summarySourceWholeTarget
	summarySourceElementTarget
)

type summarySourceTarget struct {
	kind       summarySourceTargetKind
	expression summaryExprRef
}

type summarySourceAssignment struct {
	target   summarySourceTarget
	value    summaryExprRef
	operator string
	valid    bool
	rawCall  bool
}

type summarySourceOperand struct {
	expression summaryExprRef
	valid      bool
}

type summarySourceCall struct {
	target   string
	optional bool
	tail     bool
	exact    bool
	present  bool
}

type summarySourceOperation struct {
	source         string
	kind           summarySourceOperationKind
	command        string
	target         string
	sourceArity    int
	inactive       bool
	operandUnknown bool
	assignment     summarySourceAssignment
	operands       []summarySourceOperand
	mutations      []summarySourceTarget
	call           summarySourceCall
}

func compileSummarySourceOperation(node graph.Node, expressions *summaryExpressionCache) summarySourceOperation {
	return compileSummarySourceOperationWithPolicies(node, expressions, defaultNamePolicy(), defaultSyntaxPolicy())
}

func compileSummarySourceOperationWithPolicies(node graph.Node, expressions *summaryExpressionCache, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profiles ...value2.EngineProfile) summarySourceOperation {
	return compileSummarySourceOperationWithDebug(node, expressions, policy, syntax, false, profiles...)
}

func compileSummarySourceOperationWithDebug(node graph.Node, expressions *summaryExpressionCache, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, debug bool, profiles ...value2.EngineProfile) summarySourceOperation {
	profile := value2.EngineCommon
	if len(profiles) != 0 {
		profile = profiles[0]
	}
	node = graph.AuthenticateNodeWithSyntax(node, policy, syntax, profile)
	if op, ok := compileSummarySourceAssignmentOperation(node.Source, expressions); ok {
		return op
	}
	if !debug && summaryDebugOnlyCommand(node.Command, profile) {
		return summarySourceOperation{source: node.Source, kind: summarySourceCommandOperation, command: node.Command, target: node.Target, inactive: true}
	}
	if strings.Contains(node.Command, "(") {
		if op, ok := compileSummaryModeledExpressionStatement(node.Source, expressions, policy); ok {
			return op
		}
	}
	return compileSummarySourceCommandOperation(node, expressions, profile)
}

func compileSummarySourceAssignmentOperation(source string, expressions *summaryExpressionCache) (summarySourceOperation, bool) {
	assignment, ok := compileSummarySourceAssignment(source, expressions)
	if !ok {
		return summarySourceOperation{}, false
	}
	op := summarySourceOperation{source: source, kind: summarySourceAssignmentOperation, assignment: assignment}
	if assignment.operator != "=" {
		op.mutations = []summarySourceTarget{assignment.target}
	}
	return op, true
}

func compileSummarySourceCommandOperation(node graph.Node, expressions *summaryExpressionCache, profile value2.EngineProfile) summarySourceOperation {
	if node.Command == "" {
		return summarySourceOperation{}
	}
	op := summarySourceOperation{
		source: node.Source, kind: summarySourceCommandOperation, command: node.Command, target: node.Target,
		sourceArity: summarySourceOperandArity(node.Operand()),
	}
	op.operands, op.operandUnknown = compileSummarySourceCommandOperands(node.Command, node.Operand(), profile, op.sourceArity, expressions)
	op.mutations = summarySourceContractMutations(op.command, op.operands)
	op.mutations = summarySourceIntrinsicMutations(op.command, op.operands, op.mutations)
	if op.command == "REPEAT" {
		counter, ok := expressions.parse("COUNT:0")
		if ok {
			op.mutations = append(op.mutations, summarySourceTargetFor(summarySourceOperand{expression: counter, valid: true}))
		} else {
			op.mutations = append(op.mutations, summarySourceTarget{})
		}
	}
	op.call = summarySourceDirectCall(node, op.command, profile)
	return op
}

func compileSummaryModeledExpressionStatement(source string, expressions *summaryExpressionCache, policies ...policy2.NamePolicy) (summarySourceOperation, bool) {
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	expression, contract, ok := summaryModeledStandaloneCall(source, expressions, policy)
	if !ok {
		return summarySourceOperation{}, false
	}
	return summarySourceStandaloneCallOperation(source, expression, contract), true
}

func summaryModeledStandaloneCall(source string, expressions *summaryExpressionCache, policies ...policy2.NamePolicy) (summaryExprRef, contracts.Contract, bool) {
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	expression, ok := expressions.parse(source)
	if !ok || !expression.valid() || expression.node().kind != sourceCall {
		return summaryExprRef{}, contracts.Contract{}, false
	}
	name, nameOK := policy.Normalize(policy2.NameFunctions, expression.symbol())
	contract, ok := verifierMethodContractAnyRuntime(name, int(expression.node().count))
	if !nameOK || !ok || contract.Disposition != "modeled" {
		return summaryExprRef{}, contracts.Contract{}, false
	}
	return expression, contract, true
}

func summarySourceStandaloneCallOperation(source string, expression summaryExprRef, contract contracts.Contract) summarySourceOperation {
	node := expression.node()
	operands := make([]summarySourceOperand, node.count)
	for index := range int(node.count) {
		operands[index] = summarySourceOperand{expression: expression.arg(index), valid: true}
	}
	op := summarySourceOperation{
		source: source, kind: summarySourceCommandOperation, command: key(expression.symbol()), sourceArity: int(node.count), operands: operands,
	}
	op.mutations = summarySourceMutationTargets(contract.MutationTargets, operands)
	return op
}

func summarySourceContractMutations(command string, operands []summarySourceOperand) []summarySourceTarget {
	contract, ok := verifierCommandContractAnyRuntime(command, len(operands))
	if !ok {
		return nil
	}
	return summarySourceMutationTargets(contract.MutationTargets, operands)
}

func summarySourceMutationTargets(indexes []int, operands []summarySourceOperand) []summarySourceTarget {
	mutations := make([]summarySourceTarget, len(indexes))
	for index, operand := range indexes {
		if operand >= 0 && operand < len(operands) {
			mutations[index] = summarySourceTargetFor(operands[operand])
		}
	}
	return mutations
}

func summarySourceIntrinsicMutations(command string, operands []summarySourceOperand, mutations []summarySourceTarget) []summarySourceTarget {
	if len(mutations) != 0 || command != "INC" && command != "DEC" && command != "FOR" || len(operands) == 0 {
		return mutations
	}
	return []summarySourceTarget{summarySourceTargetFor(operands[0])}
}

func summarySourceDirectCall(node graph.Node, command string, profile value2.EngineProfile) summarySourceCall {
	if !summaryDirectCallCommand(command, profile) {
		return summarySourceCall{}
	}
	return summarySourceCall{
		target: node.Target, optional: strings.HasPrefix(command, "TRY"),
		tail: strings.Contains(command, "JUMP"), exact: node.Target != "", present: true,
	}
}

func (op summarySourceOperation) summaryOperation() summaryOperation {
	result := summaryOperation{source: op.source, command: op.command, target: op.target, inactive: op.inactive, operandUnknown: op.operandUnknown}
	if op.kind == summarySourceAssignmentOperation {
		result.assignment = summaryAssignmentOp{
			target: op.assignment.target.expression, value: op.assignment.value,
			operator: op.assignment.operator, valid: op.assignment.valid,
		}
	}
	return result
}

func (op summarySourceOperation) effectsWithProfile(summary summaryOperation, profile value2.EngineProfile) (uint64, uint64, uint8) {
	if op.inactive {
		return 0, 0, 0
	}
	effects, unknown, writes := summaryOperationEffectsWithProfile(summary, profile, summarySourceOperationArity(op))
	if op.kind == summarySourceAssignmentOperation && !op.assignment.valid || op.hasUnknownMutation() {
		writes |= summaryUnknownMutableWrite
	}
	if op.kind == summarySourceAssignmentOperation && summary.assignment.target.valid() &&
		summaryEngineVariable(summary.assignment.target.symbol()) {
		effects |= summaryEffectEngine
	}
	return effects, unknown, writes
}

func (op summarySourceOperation) hasUnknownMutation() bool {
	for _, target := range op.mutations {
		if target.kind == summarySourceUnknownTarget {
			return true
		}
	}
	return false
}

func (op summarySourceOperation) refMutations(parameters []string, refs []bool, policies ...policy2.NamePolicy) []uint64 {
	if op.inactive {
		return nil
	}
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	bits := summaryMutationBits{parameters: parameters, refs: refs, policy: policy}
	for _, target := range op.mutations {
		if !target.expression.valid() {
			bits.markAll()
			continue
		}
		bits.mark(target.expression.symbol())
	}
	return bits.words()
}

func summarySourceOperationArity(op summarySourceOperation) int {
	if op.kind == summarySourceCommandOperation {
		return op.sourceArity
	}
	return len(op.operands)
}

type summaryMutationBits struct {
	parameters []string
	refs       []bool
	policy     policy2.NamePolicy
	values     []uint64
}

func (b *summaryMutationBits) mark(name string) {
	index := summaryParameterIndex(b.parameters, name, b.policy)
	if index >= 0 && index < len(b.refs) && b.refs[index] {
		b.set(index)
	}
}

func (b *summaryMutationBits) markAll() {
	for index := range b.parameters {
		if index < len(b.refs) && b.refs[index] {
			b.set(index)
		}
	}
}

func (b *summaryMutationBits) set(index int) {
	if b.values == nil {
		b.values = make([]uint64, (len(b.parameters)+63)/64)
	}
	b.values[index/64] |= uint64(1) << uint(index%64)
}

func (b *summaryMutationBits) words() []uint64 {
	for len(b.values) > 0 && b.values[len(b.values)-1] == 0 {
		b.values = b.values[:len(b.values)-1]
	}
	return b.values
}

func compileSummarySourceAssignment(
	source string,
	expressions *summaryExpressionCache,
) (summarySourceAssignment, bool) {
	left, right, operator, ok := summarySourceAssignmentParts(source)
	if !ok {
		return summarySourceAssignment{}, false
	}
	target, targetOK := expressions.parse(left)
	if !targetOK || !target.valid() || target.node().kind != sourceIdentifier && target.node().kind != sourceArray {
		return summarySourceAssignment{}, false
	}
	assignment := summarySourceAssignment{
		target:   summarySourceTargetFor(summarySourceOperand{expression: target, valid: targetOK}),
		operator: operator, valid: targetOK,
	}
	if operator == "++" || operator == "--" {
		return assignment, true
	}
	assignment.value, targetOK = expressions.parse(right)
	if !targetOK && operator == "=" {
		body := strings.TrimSpace(right)
		if len(body) >= 3 && body[0] == '{' && body[len(body)-1] == '}' {
			call, parsed := expressions.parse(strings.TrimSpace(body[1 : len(body)-1]))
			if parsed && call.valid() && call.node().kind == sourceCall && call.node().count == 0 {
				assignment.value, targetOK, assignment.rawCall = call, true, true
			}
		}
	}
	assignment.valid = assignment.valid && targetOK
	return assignment, true
}

func summarySourceAssignmentParts(source string) (string, string, string, bool) {
	return syntax.AssignmentParts(source, defaultSyntaxPolicy())
}

func compileSummarySourceOperands(source string, expressions *summaryExpressionCache) []summarySourceOperand {
	if strings.TrimSpace(source) == "" {
		return nil
	}
	parts := summarySourceOperandParts(source)
	operands := make([]summarySourceOperand, len(parts))
	for i, part := range parts {
		operands[i].expression, operands[i].valid = expressions.parse(strings.TrimSpace(part))
	}
	return operands
}

func summaryDebugOnlyCommand(command string, profile value2.EngineProfile) bool {
	variants := LookupVerifierContracts(key(command), contracts.VerifierCommandKind)
	if len(variants) == 0 {
		variants = LookupVerifierContracts(key(command), contracts.VerifierMethodKind)
	}
	seen := false
	for _, variant := range variants {
		if !variantAvailable(variant.Availability, profile) {
			continue
		}
		seen = true
		if variant.Contract.ArgumentPolicy != "debug-only" {
			return false
		}
	}
	return seen
}

func compileSummarySourceCommandOperands(command, source string, profile value2.EngineProfile, arity int, expressions *summaryExpressionCache) ([]summarySourceOperand, bool) {
	command = key(command)
	if command == "DATAFORM" || command == "RETURNFORM" {
		if _, ok := verifierCommandContract(command, profile, arity); !ok {
			return nil, true
		}
		return compileSummarySourceFormatOperands(source, expressions)
	}
	if contract, ok := verifierCommandContract(command, profile, arity); ok {
		if contract.ArgumentPolicy == "raw" {
			if strings.HasPrefix(command, "PRINTFORM") && !strings.HasPrefix(command, "PRINTFORMS") {
				return compileSummarySourceFormatOperands(source, expressions)
			}
			if runtimePlainPrint(command) {
				return nil, false
			}
		}
	}
	return compileSummarySourceOperands(source, expressions), false
}

func summarySourceOperandArity(source string) int {
	if strings.TrimSpace(source) == "" {
		return 0
	}
	return len(summarySourceOperandParts(source))
}

func compileSummarySourceFormatOperands(source string, expressions *summaryExpressionCache) ([]summarySourceOperand, bool) {
	fragments, ok := syntax.GuardedSafeFormatExpressions(source)
	if !ok {
		return nil, true
	}
	operands := make([]summarySourceOperand, 0, len(fragments))
	for _, fragment := range fragments {
		expression, parsed := expressions.parse(strings.TrimSpace(fragment))
		operands = append(operands, summarySourceOperand{expression: expression, valid: parsed})
		if !parsed {
			return operands, true
		}
	}
	return operands, false
}

func summarySourceOperandParts(source string) []string {
	parts := make([]string, 0, 1)
	start, depth, quoted, escaped := 0, 0, false, false
	for i := 0; i < len(source); i++ {
		character := source[i]
		if quoted {
			switch {
			case escaped:
				escaped = false
			case character == '\\':
				escaped = true
			case character == '"':
				quoted = false
			}
			continue
		}
		switch character {
		case '"':
			quoted = true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, source[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, source[start:])
}

func summarySourceTargetFor(operand summarySourceOperand) summarySourceTarget {
	if !operand.valid || !operand.expression.valid() {
		return summarySourceTarget{}
	}
	switch operand.expression.node().kind {
	case sourceIdentifier:
		return summarySourceTarget{kind: summarySourceWholeTarget, expression: operand.expression}
	case sourceArray:
		if summarySourceExactElement(operand.expression) {
			return summarySourceTarget{kind: summarySourceElementTarget, expression: operand.expression}
		}
		return summarySourceTarget{kind: summarySourceWholeTarget, expression: operand.expression}
	}
	return summarySourceTarget{}
}

func summarySourceExactElement(expression summaryExprRef) bool {
	node := expression.node()
	if node.kind != sourceArray || node.count == 0 {
		return false
	}
	for i := range int(node.count) {
		value, ok := evalSummaryExpression(expression.arg(i), nil, nil)
		if !ok || !value.Constant() {
			return false
		}
	}
	return true
}

func runtimePlainPrint(command string) bool {
	if !strings.HasPrefix(command, "PRINT") {
		return false
	}
	switch strings.TrimPrefix(command, "PRINT") {
	case "", "L", "W", "K", "KL", "KW", "D", "DL", "DW", "C", "LC", "CK", "LCK", "CD", "LCD", "PLAIN":
		return true
	default:
		return false
	}
}
