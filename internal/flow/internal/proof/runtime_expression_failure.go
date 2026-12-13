package proof

import (
	"fmt"
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type runtimeFailureProof struct {
	firstWhile *firstWhileOrderedProof
	condition  pkexpr.ExprCertificate
	power      [2]pkexpr.ExprCertificate
	overflow   pkexpr.ExprCertificate
	numeric    []pkexpr.ExprCertificate
	defaults   *dataTableColumnProof
	target     proofsource.VariableShapeCapability
	authority  *graph.CFGAuthority
	outcome    pkexpr.OrderedOutcome
}

func detachedProofState(reader flowstate.Reader) flowstate.Reader {
	if reader == nil {
		return nil
	}
	if sequential, ok := reader.(*sequentialDiagnosticState); ok {
		return &sequentialDiagnosticState{Reader: detachedProofState(sequential.Reader), base: detachedProofState(sequential.base), policy: sequential.policy}
	}
	if overlay, ok := reader.(floweval.OverlayStateReader); ok {
		return floweval.OverlayStateReader{Parent: detachedProofState(overlay.Parent), Values: maps.Clone(overlay.Values)}
	}
	if state, ok := reader.(flowstate.State); ok {
		return state.CloneAbstractState()
	}
	return materializeSequentialDiagnosticState(reader)
}

func (p runtimeFailureProof) verify(statement uint32) bool {
	switch {
	case p.firstWhile != nil:
		return p.firstWhile.verify(statement)
	case p.condition.Root != 0:
		return pkclaims.CertifiesAssertionFailure(p.condition, statement)
	case p.power[0].Root != 0:
		return pkclaims.CertifiesPowerCommandOverflow(p.power[0], p.power[1], statement)
	case len(p.numeric) != 0:
		replayed := p.replayNumeric(statement)
		return replayed.Completion == pkexpr.CompletionFailed && p.outcome.Completion == replayed.Completion &&
			replayed.Failure == p.outcome.Failure && maps.Equal(replayed.Writes, p.outcome.Writes)
	default:
		return pkexpr.HasLiteralDivisionOverflow(p.overflow) || pkexpr.ReachedArithmeticFailure(p.overflow) == pkexpr.DivisionOverflow
	}
}

func (p runtimeFailureProof) replayNumeric(statement uint32) pkexpr.OrderedOutcome {
	if p.defaults != nil {
		if !p.defaults.reached(model.StatementID(statement), false) {
			return pkexpr.OrderedOutcome{}
		}
		return pkclaims.ReachedOrderedDataTableDefaults(p.numeric, statement)
	}
	return pkclaims.ReachedOrderedNumericStatement(p.numeric, p.target, statement, p.authority)
}

func (c abstractCheckContext) reportRuntimeFailure(node flowcfg.Node, proof runtimeFailureProof, message, fact string) bool {
	if c.result == nil {
		return true
	}
	kind := flowreport.ProofRuntimeFailure
	code := "ERA156"
	switch proof.outcome.Failure.Kind {
	case pkexpr.OrderedNumericDomain:
		code = "ERA178"
	case pkexpr.OrderedZeroDivisor:
		kind, code = flowreport.ProofZeroDivisor, "ERA146"
	case pkexpr.OrderedArrayBounds:
		kind, code = flowreport.ProofOutOfBounds, "ERA138"
	}
	severity := flowreport.Error
	if proof.outcome.Failure.Kind == pkexpr.OrderedArrayBounds {
		severity = flowreport.Warn
	}
	var source string
	if proof.outcome.Failure.Kind != pkexpr.OrderedNoFailure && proof.outcome.Failure.Operand < len(proof.numeric) {
		source = proof.numeric[proof.outcome.Failure.Operand].Source
	}
	c.result.Metrics.RecordProofSemanticCandidate(kind)
	return addSemanticProofClaim(c.result, node.Location(), proofClaim{
		kind: kind, runtimeFailure: &proof, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity: severity, code: code, message: message, expressionSource: source,
		proofKind: flowvalue.AbstractInterpretationProof, facts: []string{fact},
	})
}

func (c abstractCheckContext) orderedNumericFailure(at int, node flowcfg.Node, state flowstate.Reader) (runtimeFailureProof, pkexpr.OrderedRuntimeFailure) {
	if c.runtimeProof == nil {
		return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	ir := flowcfg.CfgNodeIR(node)
	plan := node.Plan()
	if !plan.OrderedNumeric(ir) {
		return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	text := ir.Statement().Text
	if node.Command() == "POWER" {
		args := cfgNodeAllOperands(node)
		if len(args) != 3 || !c.commandTypeAdmission(node, state) ||
			!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, args[0], state)) {
			return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
	}
	destination, sources, ok := pkclaims.OrderedNumericStatementOperands(text, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok || len(sources) == 0 {
		return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	proof := runtimeFailureProof{authority: c.runtimeProof.CfgAuthority}
	if destination != "" {
		proof.target, ok = c.runtimeProof.CertificateVariableShape(c.functionName, destination)
		if !ok || !proof.target.IsNumericScalar() || proof.target.IsConstant() {
			return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = ir.NamePolicy()
	operands := make([]flowir.OperandIR, 0, len(sources))
	bitUpdates := plan.Numeric == contracts.NumericBitArguments
	candidate, mutates := bitUpdates, bitUpdates
	for _, source := range sources {
		operand := flowir.NewOperandIRIn(arena, source)
		if !operand.Parsed {
			return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
		arithmetic, _ := arithmeticFaultCandidate(operand)
		features := execution.Inspect(operand)
		mutates = mutates || features&execution.Mutation != 0
		candidate = candidate || arithmetic || features&execution.Index != 0
		operands = append(operands, operand)
	}
	if !candidate || !mutates {
		return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	proof, failure := c.orderedNumericOperandFailure(at, node, state, operands, proof)
	if proof.outcome.Completion == pkexpr.CompletionFailed && c.result == nil {
		retainFailure(c.outcomes, at, execution.FromNumeric(proof.outcome), proof)
	}
	return proof, failure
}

func (c abstractCheckContext) orderedNumericOperandFailure(at int, node flowcfg.Node, state flowstate.Reader, operands []flowir.OperandIR, proof runtimeFailureProof) (runtimeFailureProof, pkexpr.OrderedRuntimeFailure) {
	proof.numeric = make([]pkexpr.ExprCertificate, 0, len(operands))
	for _, operand := range operands {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
			return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
		proof.numeric = append(proof.numeric, c.printOperandCertificate(node, operand, state))
	}
	proof.outcome = proof.replayNumeric(uint32(flowcfg.CfgNodeIR(node).Index()))
	if c.result == nil && proof.outcome.Completion == pkexpr.CompletionFailed {
		frozen := detachedProofState(state)
		for index, operand := range operands {
			proof.numeric[index] = c.printOperandCertificate(node, operand, frozen)
		}
		replayed := proof.replayNumeric(uint32(flowcfg.CfgNodeIR(node).Index()))
		if replayed.Completion != proof.outcome.Completion || replayed.Failure != proof.outcome.Failure || !maps.Equal(replayed.Writes, proof.outcome.Writes) {
			return runtimeFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
		proof.outcome = replayed
	}
	return proof, proof.outcome.Failure
}

func (c abstractCheckContext) reportOrderedNumericFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if proof, ok := evidenceAt[runtimeFailureProof](c.outcomes, at); ok {
		return len(proof.numeric) != 0 && verifiedNodeReachable(c.verifyReachable, at) && c.reportOrderedFailure(node, proof)
	}
	if c.outcomes.has(at, checkedNumeric) {
		return false
	}
	proof, failure := c.orderedNumericFailure(at, node, state)
	if failure.Kind == pkexpr.OrderedNoFailure || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	return c.reportOrderedFailure(node, proof)
}

func (c abstractCheckContext) reportOrderedFailure(node flowcfg.Node, proof runtimeFailureProof) bool {
	failure := proof.outcome.Failure
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	c.stopFormattedRuntimeChecks(statement, -1)
	switch failure.Kind {
	case pkexpr.OrderedBitRange:
		return c.reportRuntimeFailure(node, proof, fmt.Sprintf("%s bit argument %d is outside 0..63", node.Command(), failure.Operand+2),
			"the evaluated bit argument is outside the native range")
	case pkexpr.OrderedNumericDomain:
		return c.reportRuntimeFailure(node, proof, fmt.Sprintf("built-in method %q receives an invalid numeric argument %d", failure.Builtin, failure.Argument+1),
			"the evaluated argument is outside the native domain")
	case pkexpr.OrderedZeroDivisor:
		return c.reportRuntimeFailure(node, proof, "division by a divisor proven to be zero", "divisor abstract value is exactly 0")
	case pkexpr.OrderedDivisionOverflow:
		return c.reportRuntimeFailure(node, proof, "division or remainder overflows the signed 64-bit range", "operands are the minimum signed 64-bit integer and -1")
	case pkexpr.OrderedArrayBounds:
		reported := c.reportRuntimeFailure(node, proof, fmt.Sprintf("index %d is outside %s dimension %d size %d", failure.Index, failure.Array, failure.Argument+1, failure.Limit),
			"the evaluated array index is outside its declared bounds")
		if reported && c.reportedOrderedArrays != nil {
			c.reportedOrderedArrays[statement] = true
		}
		return reported
	}
	return false
}

func (c abstractCheckContext) reportDivisionOverflow(at int, node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	last := len(operands)
	for last > 0 && !strings.ContainsAny(operands[last-1].Source(), "/%") {
		last--
	}
	if last == 0 {
		return false
	}
	operands = operands[:last]
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	sequential := cloneSequentialDiagnosticState(state)
	for index, operand := range operands {
		if operand.Parsed && strings.ContainsAny(operand.Source(), "/%") {
			failure, certificate := c.arithmeticFailure(at, node, operand, sequential)
			if failure == pkexpr.DivisionOverflow {
				c.stopFormattedRuntimeChecks(statement, -1)
				return c.reportRuntimeFailure(node, runtimeFailureProof{overflow: certificate},
					"division or remainder overflows the signed 64-bit range", "operands are the minimum signed 64-bit integer and -1")
			}
		}
		if index+1 < len(operands) {
			if _, complete := c.verifiedSequentialOperand(at, statement, operand, sequential); !complete && !c.ordinaryOperandCompletes(at, node, operand, sequential) {
				break
			}
		}
	}
	return false
}

func arithmeticFaultCandidate(operand flowir.OperandIR) (arithmetic, character bool) {
	if !operand.Parsed {
		return false, false
	}
	arithmetic = strings.ContainsAny(operand.Source(), "/%")
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		name := flowir.Key(operand.Arena.SymbolValue(call.Symbol()))
		switch name {
		case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR":
			arithmetic = true
		case "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
			character = true
		}
	})
	return arithmetic, character
}

func (c abstractCheckContext) arithmeticFailure(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) (pkexpr.ArithmeticFailure, pkexpr.ExprCertificate) {
	if !operand.Parsed || !c.arithmeticFailurePossible(node, operand, state) || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
		floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		return pkexpr.NoArithmeticFailure, pkexpr.ExprCertificate{}
	}
	certificate := c.printOperandCertificate(node, operand, state)
	if pkexpr.HasLiteralDivisionOverflow(certificate) {
		return pkexpr.DivisionOverflow, certificate
	}
	failure := pkexpr.ReachedArithmeticFailure(certificate)
	if failure == pkexpr.NoArithmeticFailure || !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
		return pkexpr.NoArithmeticFailure, pkexpr.ExprCertificate{}
	}
	return failure, certificate
}

func (c abstractCheckContext) reachedNestedFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader, check func(flowir.OperandIR) bool) bool {
	if !operand.Parsed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	var reached func(flowir.OperandIR) bool
	reached = func(current flowir.OperandIR) bool {
		expression, ok := current.Node()
		if !ok {
			return false
		}
		if check(current) {
			return true
		}
		complete := func(operand flowir.OperandIR) bool {
			return c.ordinaryOperandCompletes(at, node, operand, state)
		}
		switch expression.Kind {
		case model.ExprUnary:
			return reached(current.Subexpression(expression.Left))
		case model.ExprBinary:
			op := current.Arena.SymbolValue(expression.Symbol())
			left, right := expression.Left, expression.Right
			plan := contracts.BinaryFor(op)
			if plan.DivisorFirst {
				left, right = right, left
			}
			first := current.Subexpression(left)
			if reached(first) {
				return true
			}
			if plan.DivisorFirst || plan.Lazy {
				value, ok := c.verifiedRuntimeOperand(at, statement, first, state)
				if !ok || !value.IsConstant() {
					return false
				}
				if _, skipped := floweval.AbstractShortCircuitValue(value, op); skipped || plan.DivisorFirst && value.Min == 0 {
					return false
				}
			} else if !complete(first) {
				return false
			}
			return reached(current.Subexpression(right))
		case model.ExprConditional:
			condition := current.Subexpression(expression.Left)
			if reached(condition) {
				return true
			}
			value, known := c.verifiedRuntimeOperand(at, statement, condition, state)
			if !known || !value.IsConstant() {
				return false
			}
			branch := expression.Third
			if value.Min != 0 {
				branch = expression.Right
			}
			return reached(current.Subexpression(branch))
		case model.ExprArray, model.ExprCall:
			args := current.Arena.ArgSpan(expression.Left, expression.Count)
			if expression.Kind == model.ExprCall {
				name := flowir.Key(current.Arena.SymbolValue(expression.Symbol()))
				if isCharacterAggregate(name) {
					return false
				}
				args = runtimeCheckCallArgumentIDs(current.Arena, expression, state)
			}
			for _, id := range args {
				arg := current.Subexpression(id)
				if reached(arg) {
					return true
				}
				if !complete(arg) {
					break
				}
			}
		}
		return false
	}
	return reached(operand)
}

func (c abstractCheckContext) assertionFailure(at int, node flowcfg.Node, state flowstate.Reader) (runtimeFailureProof, bool) {
	if c.result != nil {
		if saved, ok := evidenceAt[runtimeFailureProof](c.outcomes, at); ok {
			return saved, saved.condition.Root != 0
		}
	}
	if node.Command() != "ASSERT" || !flowcfg.CfgNodeSyntaxPolicy(node).Effective().Debug {
		return runtimeFailureProof{}, false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed {
		return runtimeFailureProof{}, false
	}
	operand := operands[0]
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	preview := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, c.runtimeProof, statement)
	if !preview.IsConstant() || preview.Min != 0 {
		return runtimeFailureProof{}, false
	}
	if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
		return runtimeFailureProof{}, false
	}
	p := runtimeFailureProof{condition: c.printOperandCertificate(node, operand, state)}
	return p, p.verify(uint32(statement))
}

func (c abstractCheckContext) powerOverflow(at int, node flowcfg.Node, args []flowir.OperandIR, state flowstate.Reader) (runtimeFailureProof, bool) {
	if c.result != nil {
		if saved, ok := evidenceAt[runtimeFailureProof](c.outcomes, at); ok {
			return saved, saved.power[0].Root != 0
		}
	}
	if len(args) < 3 || !c.commandTypeAdmission(node, state) {
		return runtimeFailureProof{}, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if !floweval.ExpressionHasStateMutation(args[1].Arena, args[1].Expression) && !floweval.ExpressionHasStateMutation(args[2].Arena, args[2].Expression) {
		var preview [2]flowvalue.Value
		for i, arg := range args[1:3] {
			preview[i] = floweval.EvalAbstractRuntimeReaderID(arg.Arena, arg.Expression, state, c.runtimeProof, statement)
		}
		if !numericArgumentInvalid("POWER", 1, preview[:]) {
			return runtimeFailureProof{}, false
		}
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, args[0], state)) {
		return runtimeFailureProof{}, false
	}
	for _, arg := range args[1:3] {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}) {
			return runtimeFailureProof{}, false
		}
	}
	p := runtimeFailureProof{power: [2]pkexpr.ExprCertificate{c.printOperandCertificate(node, args[1], state), c.printOperandCertificate(node, args[2], state)}}
	return p, p.verify(uint32(statement))
}

func (c abstractCheckContext) bitConstruction(_ int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	ir := flowcfg.CfgNodeIR(node)
	operands := ir.CachedOperands().Slice()
	outcome := execution.BitConstruction(operands)
	if !outcome.Failed() || len(operands) < 2 || c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil {
		return execution.Outcome{}
	}
	target, ok := operands[0].Node()
	if !ok || target.Kind != model.ExprName {
		return execution.Outcome{}
	}
	shape, ok := c.runtimeProof.CertificateVariableShape(c.functionName, operands[0].Arena.SymbolValue(target.Symbol()))
	if !ok {
		return execution.Outcome{}
	}
	certificates := make([]pkexpr.ExprCertificate, 0, len(operands)-1)
	for _, operand := range operands[1:] {
		if !operand.Parsed {
			return execution.Outcome{}
		}
		certificates = append(certificates, c.printOperandCertificate(node, operand, state))
	}
	if !pkclaims.BitConstructionFailure(certificates, shape, uint32(ir.Index()), c.runtimeProof.CfgAuthority, outcome.Reached) {
		return execution.Outcome{}
	}
	return outcome
}
