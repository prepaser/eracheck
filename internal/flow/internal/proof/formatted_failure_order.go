package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

type expressionFailureOrder uint8

const (
	expressionFailureUnknown expressionFailureOrder = iota
	expressionFailureComplete
	expressionFailureCall
	expressionFailureZero
)

func (c abstractCheckContext) formattedFirstFailure(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) (int, bool, bool) {
	if c.runtimeProof == nil || state == nil || !operand.Parsed {
		return -1, false, false
	}
	if floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
		root, ok := operand.Node()
		if !ok || root.Kind != model.ExprCall {
			return -1, false, false
		}
		args := operand.Arena.ArgSpan(root.Left, root.Count)
		if len(args) == 0 {
			return -1, false, false
		}
		last := operand.Arena.NodeAt(args[len(args)-1])
		if last.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operand.Arena.SymbolValue(last.Symbol())) {
			return -1, false, false
		}
		for _, arg := range args[:len(args)-1] {
			if floweval.ExpressionHasStateMutation(operand.Arena, arg) {
				return -1, false, false
			}
		}
	}
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil {
		return -1, false, false
	}
	statement := model.StatementID(ir.Index())
	record := ir.Model.Reader.StatementRef(statement)
	if record == nil {
		return -1, false, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return -1, false, false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	callChecks := make(map[string]int)

	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := c.result.RuntimeChecks[index]
		if check.OnConstruction || check.Suppressed || check.Unreachable || check.Site == 0 || int(check.Site) > len(calls) {
			continue
		}
		source := ir.Model.Reader.Text(calls[check.Site-1].Text)
		if source == "" || !strings.Contains(operand.Source(), source) {
			continue
		}
		store := model.NewExprStore()
		id, parsed := model.ParseExecutionExpressionWithPolicy(&store, source, runtimeCheckModelSyntaxPolicy(c.runtimeProof.SyntaxPolicy))
		if !parsed {
			continue
		}
		arena := &flowir.Arena{Store: &store, NamePolicy: ir.NamePolicy()}
		canonical := flowir.ExpressionSourceID(arena, id)
		if _, found := callChecks[canonical]; !found {
			callChecks[canonical] = index
		}
	}
	type verifiedOperand struct {
		value flowvalue.Value
		valid bool
	}
	verifiedLeaves := make(map[string]verifiedOperand)
	verified := func(id model.ExprID) (flowvalue.Value, bool) {
		current := operand.Arena.NodeAt(id)
		if current.Kind != model.ExprName && current.Kind != model.ExprInteger && current.Kind != model.ExprString {
			return c.verifiedRuntimeOperand(at, statement, operand.Subexpression(id), state)
		}
		source := flowir.ExpressionSourceID(operand.Arena, id)
		if cached, ok := verifiedLeaves[source]; ok {
			return cached.value, cached.valid
		}
		value, valid := c.verifiedRuntimeOperand(at, statement, operand.Subexpression(id), state)
		verifiedLeaves[source] = verifiedOperand{value: value, valid: valid}
		return value, valid
	}
	var sameCallFacts func(model.ExprID) bool
	sameCallFacts = func(id model.ExprID) bool {
		if !operand.Arena.Contains(id) {
			return false
		}
		current := operand.Arena.NodeAt(id)
		if current.Kind == model.ExprName || current.Kind == model.ExprArray {
			entry, reached := c.states.Reader(at)
			if !reached {
				return false
			}
			before, beforeOK := c.verifiedRuntimeOperand(at, statement, operand.Subexpression(id), entry)
			after, afterOK := verified(id)
			return beforeOK && afterOK && flowvalue.SameProofValue(before, after)
		}
		var children []model.ExprID
		switch current.Kind {
		case model.ExprUnary:
			children = []model.ExprID{current.Left}
		case model.ExprBinary:
			children = []model.ExprID{current.Left, current.Right}
		case model.ExprConditional:
			children = []model.ExprID{current.Left, current.Right, current.Third}
		case model.ExprCall:
			children = operand.Arena.ArgSpan(current.Left, current.Count)
		}
		for _, child := range children {
			if !sameCallFacts(child) {
				return false
			}
		}
		return true
	}
	numeric := make(map[model.ExprID]bool)
	var visit func(model.ExprID) (int, expressionFailureOrder)
	visit = func(id model.ExprID) (int, expressionFailureOrder) {
		if !operand.Arena.Contains(id) {
			return -1, expressionFailureUnknown
		}
		current := operand.Arena.NodeAt(id)
		next := func(child model.ExprID) (int, expressionFailureOrder) {
			return visit(child)
		}
		children := func(ids ...model.ExprID) (int, expressionFailureOrder) {
			for _, child := range ids {
				index, order := next(child)
				if order != expressionFailureComplete {
					return index, order
				}
			}
			return -1, expressionFailureComplete
		}
		switch current.Kind {
		case model.ExprInteger, model.ExprString, model.ExprName:
		case model.ExprUnary:
			if index, order := children(current.Left); order != expressionFailureComplete {
				return index, order
			}
			if floweval.IsIncrementOperator(operand.Arena.SymbolValue(current.Symbol())) {
				if _, _, ok := c.verifiedFormattedIncrement(at, statement, operand.Subexpression(id), state); ok {
					numeric[id] = true
					return -1, expressionFailureComplete
				}
				return -1, expressionFailureUnknown
			}
			if numeric[current.Left] {
				switch operand.Arena.SymbolValue(current.Symbol()) {
				case "+", "-", "!", "~":
					numeric[id] = true
					return -1, expressionFailureComplete
				}
			}
		case model.ExprArray:
			if index, order := children(operand.Arena.ArgSpan(current.Left, current.Count)...); order != expressionFailureComplete {
				return index, order
			}
		case model.ExprBinary:
			op := operand.Arena.SymbolValue(current.Symbol())
			first, second := current.Left, current.Right
			if contracts.BinaryFor(op).DivisorFirst {
				first, second = current.Right, current.Left
			}
			if index, order := children(first); order != expressionFailureComplete {
				return index, order
			}
			if contracts.BinaryFor(op).DivisorFirst {
				value, valid := verified(first)
				if !valid {
					return -1, expressionFailureUnknown
				}
				if value.IsConstant() && value.Min == 0 {
					return -1, expressionFailureZero
				}
				if !value.Known() || value.Min <= 0 && value.Max >= 0 {
					return -1, expressionFailureUnknown
				}
			} else if contracts.BinaryFor(op).Lazy {
				value, valid := verified(first)
				if !valid || !value.IsConstant() {
					return -1, expressionFailureUnknown
				}
				if _, skipped := floweval.AbstractShortCircuitValue(value, op); skipped {
					numeric[id] = true
					return -1, expressionFailureComplete
				}
			}
			if index, order := children(second); order != expressionFailureComplete {
				return index, order
			}
			if numeric[current.Left] && numeric[current.Right] {
				switch op {
				case "+", "-", "*", "&", "|", "^", "<<", ">>", "==", "!=", "<", "<=", ">", ">=", "&&", "||", "^^", "!&", "!|":
					numeric[id] = true
					return -1, expressionFailureComplete
				}
			}
		case model.ExprConditional:
			if index, order := children(current.Left); order != expressionFailureComplete {
				return index, order
			}
			condition, valid := verified(current.Left)
			if !valid || !condition.IsConstant() {
				return -1, expressionFailureUnknown
			}
			branch := current.Third
			if condition.Min != 0 {
				branch = current.Right
			}
			if index, order := children(branch); order != expressionFailureComplete {
				return index, order
			}
		case model.ExprCall:
			if index, order := children(runtimeCheckCallArgumentIDs(operand.Arena, current, state)...); order != expressionFailureComplete {
				return index, order
			}
			canonical := flowir.ExpressionSourceID(operand.Arena, id)
			if index, found := callChecks[canonical]; found && sameCallFacts(id) {
				return index, expressionFailureCall
			}
			if index, found := c.formattedDeferredGuardFailure(at, node, operand, id, state); found {
				return index, expressionFailureCall
			}
		default:
			return -1, expressionFailureUnknown
		}
		if _, valid := verified(id); !valid {
			return -1, expressionFailureUnknown
		}
		isString, known := c.operandStringType(operand.Subexpression(id), state)
		numeric[id] = known && !isString
		return -1, expressionFailureComplete
	}
	index, order := visit(operand.Expression)
	switch order {
	case expressionFailureCall:
		return index, false, true
	case expressionFailureZero:
		return -1, true, true
	default:
		return -1, false, false
	}
}

func (c abstractCheckContext) suppressExpressionChecksAfterFirstFailure(at int, node flowcfg.Node, state flowstate.Reader) {
	if !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
		return
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if !hasPendingRuntimeFailure(c.result, statement) {
		return
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if len(operands) == 0 {
		return
	}
	if len(operands) > 1 && !c.printOperandsConstruct(at, node, operands, state) {
		first := operands[0]
		if floweval.ResourceContractEngine(state) != "common" || !first.Parsed ||
			!floweval.LoadTimeLegacyGetbitParseFailure(first.Arena, first.Expression, state) ||
			!c.printOperandsConstructWithLegacy(at, node, operands, state, false) {
			return
		}
	}
	sequential := cloneSequentialDiagnosticState(state)
	for _, operand := range operands {
		if !floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) && c.printOperandCompletes(at, node, operand, sequential) {
			continue
		}
		index, zero, known := c.formattedFirstFailure(at, node, operand, sequential)
		if !known && c.printOperandInvalidArray(at, node, operand, sequential) {
			known = true
			index = -1
		}
		if known {
			if zero {
				ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
				if !c.FactLineage().VerifyExpression(at, ref) {
					return
				}
				certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, sequential, operand.Source(),
					flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
				if !flowcertificate.CertificateHasZeroDivision(certificate) {
					return
				}
			}
			for _, checkIndex := range runtimeCheckIndexes(c.result, statement) {
				check := &c.result.RuntimeChecks[checkIndex]
				if checkIndex != index && check.Site != 0 && !check.OnConstruction {
					check.Unreachable = true
				}
			}
			return
		}
		if !c.printOperandCompletes(at, node, operand, sequential) {
			return
		}
		var memo *floweval.AbstractEvaluationMemo
		applySequentialDiagnosticExpression(operand.Arena, operand.Expression, sequential, &memo, c.runtimeProof, statement)
	}
}
