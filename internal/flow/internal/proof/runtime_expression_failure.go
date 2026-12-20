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

type assertionProof struct{ condition pkexpr.ExprCertificate }
type powerOverflowProof struct{ base, exponent pkexpr.ExprCertificate }
type divisionOverflowProof struct{ operand pkexpr.ExprCertificate }

type numericFailureProof struct {
	numeric   []pkexpr.ExprCertificate
	defaults  *dataTableColumnProof
	target    proofsource.VariableShapeCapability
	authority *graph.CFGAuthority
	outcome   pkexpr.OrderedOutcome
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

func (p *assertionProof) verifyFailure(claim proofClaim) bool {
	return claim.kind == flowreport.ProofRuntimeFailure && claim.code == "ERA156" && pkclaims.CertifiesAssertionFailure(p.condition, uint32(claim.statement))
}

func (p *powerOverflowProof) verifyFailure(claim proofClaim) bool {
	return claim.kind == flowreport.ProofRuntimeFailure && claim.code == "ERA156" && pkclaims.CertifiesPowerCommandOverflow(p.base, p.exponent, uint32(claim.statement))
}

func (p *divisionOverflowProof) verifyFailure(claim proofClaim) bool {
	return claim.kind == flowreport.ProofRuntimeFailure && claim.code == "ERA156" && (pkexpr.HasLiteralDivisionOverflow(p.operand) || pkexpr.ReachedArithmeticFailure(p.operand) == pkexpr.DivisionOverflow)
}

func (p *numericFailureProof) verifyFailure(claim proofClaim) bool {
	if !claim.matchesOrderedFailure(p.outcome.Failure) {
		return false
	}
	replayed := p.replayNumeric(uint32(claim.statement))
	return replayed.Completion == pkexpr.CompletionFailed && p.outcome.Completion == replayed.Completion &&
		replayed.Failure == p.outcome.Failure && maps.Equal(replayed.Writes, p.outcome.Writes)
}

func (p numericFailureProof) replayNumeric(statement uint32) pkexpr.OrderedOutcome {
	if p.defaults != nil {
		if !p.defaults.reached(model.StatementID(statement), false) {
			return pkexpr.OrderedOutcome{}
		}
		return pkclaims.ReachedOrderedDataTableDefaults(p.numeric, statement)
	}
	return pkclaims.ReachedOrderedNumericStatement(p.numeric, p.target, statement, p.authority)
}

func (c abstractCheckContext) reportRuntimeFailure(node flowcfg.Node, proof failureProof, message, fact string) bool {
	if c.result == nil {
		return true
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofRuntimeFailure)
	return addSemanticProofClaim(c.result, node.Location(), proofClaim{
		kind: flowreport.ProofRuntimeFailure, failure: proof, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity: flowreport.Error, code: "ERA156", message: message, proofKind: flowvalue.AbstractInterpretationProof, facts: []string{fact},
	})
}

func (c abstractCheckContext) orderedNumericFailure(at int, node flowcfg.Node, state flowstate.Reader) (numericFailureProof, pkexpr.OrderedRuntimeFailure) {
	if c.runtimeProof == nil {
		return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	ir := flowcfg.CfgNodeIR(node)
	plan := node.Plan()
	if !plan.OrderedNumeric(ir) {
		return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	text := ir.Statement().Text
	if node.Command() == "POWER" {
		args := cfgNodeAllOperands(node)
		if len(args) != 3 || !c.commandTypeAdmission(node, state) ||
			!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, args[0], state)) {
			return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
	}
	destination, sources, ok := pkclaims.OrderedNumericStatementOperands(text, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok || len(sources) == 0 {
		return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	proof := numericFailureProof{authority: c.runtimeProof.CfgAuthority}
	if destination != "" {
		proof.target, ok = c.runtimeProof.CertificateVariableShape(c.functionName, destination)
		if !ok || !proof.target.IsNumericScalar() || proof.target.IsConstant() {
			return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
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
			return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
		arithmetic, _ := arithmeticFaultCandidate(operand)
		features := execution.Inspect(operand)
		mutates = mutates || features&execution.Mutation != 0
		candidate = candidate || arithmetic || features&execution.Index != 0
		operands = append(operands, operand)
	}
	if !candidate || !mutates {
		return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
	}
	proof, failure := c.orderedNumericOperandFailure(at, node, state, operands, proof)
	if proof.outcome.Completion == pkexpr.CompletionFailed && c.result == nil {
		retainFailure(c.outcomes, at, execution.FromNumeric(proof.outcome), proof)
	}
	return proof, failure
}

func (c abstractCheckContext) orderedNumericOperandFailure(at int, node flowcfg.Node, state flowstate.Reader, operands []flowir.OperandIR, proof numericFailureProof) (numericFailureProof, pkexpr.OrderedRuntimeFailure) {
	proof.numeric = make([]pkexpr.ExprCertificate, 0, len(operands))
	for _, operand := range operands {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
			return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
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
			return numericFailureProof{}, pkexpr.OrderedRuntimeFailure{}
		}
		proof.outcome = replayed
	}
	return proof, proof.outcome.Failure
}

func (c abstractCheckContext) reportOrderedNumericFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if proof, ok := evidenceAt[numericFailureProof](c.outcomes, at); ok {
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

func orderedDiagnostic(kind pkexpr.OrderedFailureKind) (flowreport.ProofClaimKind, string) {
	switch kind {
	case pkexpr.OrderedNumericDomain:
		return flowreport.ProofRuntimeFailure, "ERA178"
	case pkexpr.OrderedZeroDivisor:
		return flowreport.ProofZeroDivisor, "ERA146"
	case pkexpr.OrderedArrayBounds:
		return flowreport.ProofOutOfBounds, "ERA138"
	case pkexpr.OrderedBitRange, pkexpr.OrderedDivisionOverflow:
		return flowreport.ProofRuntimeFailure, "ERA156"
	}
	return 0, ""
}

func (claim proofClaim) matchesOrderedFailure(failure pkexpr.OrderedRuntimeFailure) bool {
	kind, code := orderedDiagnostic(failure.Kind)
	return code != "" && claim.kind == kind && claim.code == code
}

func orderedFailureClaim(statement model.StatementID, command string, failure pkexpr.OrderedRuntimeFailure, proof failureProof) (proofClaim, bool) {
	kind, code := orderedDiagnostic(failure.Kind)
	severity := flowreport.Error
	var message, fact string
	switch failure.Kind {
	case pkexpr.OrderedBitRange:
		message = fmt.Sprintf("%s bit argument %d is outside 0..63", command, failure.Operand+2)
		fact = "the evaluated bit argument is outside the native range"
	case pkexpr.OrderedNumericDomain:
		message = fmt.Sprintf("built-in method %q receives an invalid numeric argument %d", failure.Builtin, failure.Argument+1)
		fact = "the evaluated argument is outside the native domain"
	case pkexpr.OrderedZeroDivisor:
		message, fact = "division by a divisor proven to be zero", "divisor abstract value is exactly 0"
	case pkexpr.OrderedDivisionOverflow:
		message, fact = "division or remainder overflows the signed 64-bit range", "operands are the minimum signed 64-bit integer and -1"
	case pkexpr.OrderedArrayBounds:
		severity = flowreport.Warn
		message = fmt.Sprintf("index %d is outside %s dimension %d size %d", failure.Index, failure.Array, failure.Argument+1, failure.Limit)
		fact = "the evaluated array index is outside its declared bounds"
	default:
		return proofClaim{}, false
	}
	return proofClaim{kind: kind, code: code, statement: statement, failure: proof, severity: severity, message: message, proofKind: flowvalue.AbstractInterpretationProof, facts: []string{fact}}, true
}

func (c abstractCheckContext) reportOrderedFailure(node flowcfg.Node, proof numericFailureProof) bool {
	source := ""
	failure := proof.outcome.Failure
	if failure.Kind != pkexpr.OrderedNoFailure && failure.Operand < len(proof.numeric) {
		source = proof.numeric[failure.Operand].Source
	}
	return c.publishOrderedFailure(node, failure, &proof, source)
}

func (c abstractCheckContext) publishOrderedFailure(node flowcfg.Node, failure pkexpr.OrderedRuntimeFailure, proof failureProof, source string) bool {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	c.stopFormattedRuntimeChecks(statement, -1)
	claim, ok := orderedFailureClaim(statement, node.Command(), failure, proof)
	if !ok || c.result == nil {
		return ok
	}
	claim.expressionSource = source
	c.result.Metrics.RecordProofSemanticCandidate(claim.kind)
	reported := addSemanticProofClaim(c.result, node.Location(), claim)
	if reported && claim.kind == flowreport.ProofOutOfBounds && c.reportedOrderedArrays != nil {
		c.reportedOrderedArrays[statement] = true
	}
	return reported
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
				return c.reportRuntimeFailure(node, &divisionOverflowProof{certificate},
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

func (c abstractCheckContext) assertionFailure(at int, node flowcfg.Node, state flowstate.Reader) (*assertionProof, bool) {
	if c.result != nil {
		if saved, ok := evidenceAt[*assertionProof](c.outcomes, at); ok {
			return saved, true
		}
	}
	if node.Command() != "ASSERT" || !flowcfg.CfgNodeSyntaxPolicy(node).Effective().Debug {
		return nil, false
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, true)
	if len(operands) != 1 || !operands[0].Parsed {
		return nil, false
	}
	operand := operands[0]
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	preview := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, c.runtimeProof, statement)
	if !preview.IsConstant() || preview.Min != 0 {
		return nil, false
	}
	if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
		return nil, false
	}
	p := &assertionProof{condition: c.printOperandCertificate(node, operand, state)}
	return p, pkclaims.CertifiesAssertionFailure(p.condition, uint32(statement))
}

func (c abstractCheckContext) powerOverflow(at int, node flowcfg.Node, args []flowir.OperandIR, state flowstate.Reader) (*powerOverflowProof, bool) {
	if c.result != nil {
		if saved, ok := evidenceAt[*powerOverflowProof](c.outcomes, at); ok {
			return saved, true
		}
	}
	if len(args) < 3 || !c.commandTypeAdmission(node, state) {
		return nil, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if !floweval.ExpressionHasStateMutation(args[1].Arena, args[1].Expression) && !floweval.ExpressionHasStateMutation(args[2].Arena, args[2].Expression) {
		var preview [2]flowvalue.Value
		for i, arg := range args[1:3] {
			preview[i] = floweval.EvalAbstractRuntimeReaderID(arg.Arena, arg.Expression, state, c.runtimeProof, statement)
		}
		if !numericArgumentInvalid("POWER", 1, preview[:]) {
			return nil, false
		}
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, args[0], state)) {
		return nil, false
	}
	for _, arg := range args[1:3] {
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}) {
			return nil, false
		}
	}
	p := &powerOverflowProof{c.printOperandCertificate(node, args[1], state), c.printOperandCertificate(node, args[2], state)}
	return p, pkclaims.CertifiesPowerCommandOverflow(p.base, p.exponent, uint32(statement))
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
