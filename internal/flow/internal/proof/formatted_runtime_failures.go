package proof

import (
	"math"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type formattedFailure struct {
	zero        *flowcertificate.Certificate
	widthSource string
	widthValue  int
}

func (formattedFailure) verifiedExecutionFailure() {}

func (c abstractCheckContext) retainFormattedZero(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, detachedProofState(state), operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	if !flowcertificate.CertificateHasZeroDivision(certificate) {
		return false
	}
	retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 1), formattedFailure{zero: &certificate})
	return true
}

func (c abstractCheckContext) retainFormattedWidth(at int, source string, value int) bool {
	retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 1), formattedFailure{widthSource: source, widthValue: value})
	return true
}

func (c abstractCheckContext) reportRetainedFormattedFailure(at int, node flowcfg.Node) bool {
	if c.result == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	failure, ok := evidenceAt[formattedFailure](c.outcomes, at)
	if !ok {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if failure.zero != nil {
		c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
		addSemanticProofClaim(c.result, node.Location(), proofClaim{kind: flowreport.ProofZeroDivisor, formattedZero: failure.zero,
			expressionSource: failure.zero.Source, statement: statement, severity: flowreport.Error, code: "ERA146",
			message: "division by a divisor proven to be zero", proofKind: flowvalue.AbstractInterpretationProof,
			facts: []string{"divisor abstract value is exactly 0"}})
	} else if failure.widthSource != "" && int32(failure.widthValue) < 0 {
		AddCandidates(c.result, []model.DiagnosticCandidate{{At: model.Location(node.Location()), Code: "ERA156", Message: "numeric formatted width narrows to a negative value"}})
	}
	c.stopFormattedRuntimeChecks(statement, -1)
	return true
}

func (c abstractCheckContext) formattedConstructionFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	return c.formattedArgumentRejected(at, node, state) || c.formattedReductionFault(at, node, state)
}

func (c abstractCheckContext) formattedReductionFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !node.RawStringAssignment && !contracts.FormattedArguments(node.Command()) {
		return false
	}
	source, ok := c.formattedPaddingSource(at, node, state)
	if !ok {
		return false
	}
	if !strings.ContainsAny(source, "/%(") {
		return false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	fault, stopped := false, false
	model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, role model.FormattedExpressionRole) {
		if stopped {
			return
		}
		operand := flowir.NewOperandIRIn(arena, expression)
		if !operand.Parsed || floweval.LoadTimeKnownNonDivisionFailure(arena, operand.Expression, state) {
			stopped = true
			return
		}
		if isString, known := c.formattedOperandStringType(operand, state, 0, node); known && isString != (role == model.FormattedStringValue) {
			stopped = true
			return
		}
		certificate := c.printOperandCertificate(node, operand, state)
		if pkexpr.HasLiteralZeroDivision(certificate) {
			fault, stopped = true, true
		} else if !pkexpr.CertifiesExpressionConstruction(certificate) {
			stopped = true
		}
	})
	return fault
}

func (c abstractCheckContext) formattedArgumentRejected(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil {
		return false
	}
	if !node.RawStringAssignment && !contracts.FormattedArguments(node.Command()) {
		ir := flowcfg.CfgNodeIR(node)
		if !strings.Contains(ir.Statement().Text, `@"`) {
			return false
		}
		if c.formattedSourceTypeRejected(node, ir.Statement().Text, state, false) {
			return true
		}
		if assignment, ok := ir.CachedAssignment(); ok {
			return c.invalidFormattedOperand(assignment.Value)
		}
		return slices.ContainsFunc(ordinaryPrintedOperands(ir), c.invalidFormattedOperand)
	}
	source, ok := c.formattedPaddingSource(at, node, state)
	if !ok {
		return false
	}
	body := model.ParseFormattedBody(source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
	return body.Invalid || c.formattedSourceTypeRejected(node, source, state, true)
}

func (c abstractCheckContext) formattedSourceTypeRejected(node flowcfg.Node, source string, state flowstate.Reader, raw bool) bool {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	invalid := false
	visit := func(expression string, role model.FormattedExpressionRole) {
		operand := flowir.NewOperandIRIn(arena, expression)
		if c.operandConstructionRejected(node, operand, state) {
			invalid = true
			return
		}
		if isString, known := c.formattedOperandStringType(operand, state, 0, node); known && isString != (role == model.FormattedStringValue) {
			invalid = true
		}
	}
	if raw {
		model.WalkFormattedBodyDirectExpressions(source, syntax, visit)
	} else {
		model.WalkFormattedStringTypedExpressions(source, syntax, visit)
	}
	return invalid
}

func (c abstractCheckContext) invalidFormattedOperand(operand flowir.OperandIR) bool {
	if !operand.Parsed || operand.Arena == nil {
		return false
	}
	stack := []model.ExprID{operand.Expression}
	for len(stack) != 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !operand.Arena.Contains(id) {
			continue
		}
		current := operand.Arena.NodeAt(id)
		switch current.Kind {
		case model.ExprString:
			if current.FormattedDynamic() && current.FormattedSource() != 0 {
				source := operand.Arena.SymbolValue(current.FormattedSource())
				body := model.ParseFormattedBody(source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
				if body.Invalid {
					return true
				}
			}
		case model.ExprUnary:
			stack = append(stack, current.Left)
		case model.ExprBinary:
			stack = append(stack, current.Left, current.Right)
		case model.ExprConditional:
			stack = append(stack, current.Left, current.Right, current.Third)
		case model.ExprCall, model.ExprArray:
			stack = append(stack, operand.Arena.ArgSpan(current.Left, current.Count)...)
		}
	}
	return false
}

func (c abstractCheckContext) formattedConstructionFails(at int, node flowcfg.Node, state flowstate.Reader) bool {
	return c.formattedArgumentRejected(at, node, state) || c.formattedConstructionFailsAfterAdmission(at, node, state)
}

func (c abstractCheckContext) formattedConstructionFailsAfterAdmission(at int, node flowcfg.Node, state flowstate.Reader) bool {
	ir := flowcfg.CfgNodeIR(node)
	text := ir.Statement().Text
	if c.formattedReductionFault(at, node, state) {
		return true
	}
	if strings.Contains(text, `@"`) {
		statement := model.StatementID(ir.Index())
		for _, index := range runtimeCheckIndexes(c.result, statement) {
			check := c.result.RuntimeChecks[index]
			if check.OnConstruction && !check.Suppressed && !check.Unreachable && check.Candidate.Code == "ERA146" {
				return true
			}
		}
	}
	if !strings.ContainsAny(text, "{%") || !strings.Contains(text, "(") {
		return false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	engine := floweval.ResourceContractEngine(state)
	failed := false
	check := func(operand flowir.OperandIR) {
		if !operand.Parsed {
			return
		}
		visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
			name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(call.Symbol()))
			spec, known := flowir.BuiltinSpecForPolicy(c.namePolicy, name)
			if !known || spec.Kind&contracts.BuiltinMethod == 0 || !floweval.BuiltinAvailableInState(name, state) ||
				flowcertificate.AbstractBuiltinShadowed(state, name) {
				return
			}
			args := operand.Arena.ArgSpan(call.Left, call.Count)
			sources := make([]string, len(args))
			arguments := make([]model.Argument, len(args))
			for i, arg := range args {
				sources[i] = flowir.ExpressionSourceID(operand.Arena, arg)
				arguments[i].Source = sources[i]
				if operand.Arena.Contains(arg) {
					arguments[i].ValueString, arguments[i].ValueKnown = c.operandStringType(flowir.OperandIR{Arena: operand.Arena, Expression: arg, Parsed: true}, state)
				}
			}
			contract := spec.MethodContractForEngine(engine)
			issues, proceed, countOnly := contracts.CheckBuiltinMethodShape(model.Location{}, name, sources, contract, spec.CountContractsForEngine(engine))
			if len(issues) != 0 {
				failed = true
			}
			if proceed {
				if countOnly {
					if counted, ok := contracts.CountMethodContract(name, len(args)); ok {
						contract = &counted
					} else {
						contract = nil
					}
				}
				if contract != nil && len(contracts.CheckBuiltinMethodTypes(model.Location{}, name, arguments, *contract, name == "RAND")) != 0 {
					failed = true
				}
			}
			if engine == "emuera-1824" && name == "GETBIT" && len(sources) == 2 {
				if bit, literal := model.ParseIntLiteral(strings.TrimSpace(sources[1])); literal && (bit < 0 || bit > 63) {
					failed = true
				}
			}
		})
	}
	visit := func(expression string, _ model.FormattedExpressionRole) {
		check(flowir.NewOperandIRIn(arena, expression))
	}
	if node.RawStringAssignment || contracts.FormattedArguments(node.Command()) {
		if source, ok := c.formattedPaddingSource(at, node, state); ok {
			model.WalkFormattedBodyDirectExpressions(source, syntax, visit)
		}
	} else {
		model.WalkFormattedStringTypedExpressions(text, syntax, visit)
		if assignment, ok := ir.CachedAssignment(); ok {
			check(assignment.Value)
		} else if operands := ordinaryPrintedOperands(ir); len(operands) != 0 {
			for _, operand := range operands {
				check(operand)
			}
		} else {
			check(ir.CachedExpression())
		}
	}
	return failed
}

func (c abstractCheckContext) reportFormattedRuntimeFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	if c.reportRetainedFormattedFailure(at, node) {
		return true
	}
	if c.reportGeneratedFormattedFailure(at, node, state) {
		return true
	}
	ir := flowcfg.CfgNodeIR(node)
	if !strings.ContainsAny(ir.Statement().Text, "{%") {
		return false
	}
	source, ok := c.formattedPaddingSource(at, node, state)
	if !ok || !strings.ContainsAny(source, "{%") {
		return false
	}
	return c.reportFormattedSourceFailure(at, node, state, source, 0)
}

func (c abstractCheckContext) reportFormattedSourceFailure(at int, node flowcfg.Node, state flowstate.Reader, source string, depth int) bool {
	if depth >= 32 {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	statement := model.StatementID(ir.Index())
	if !strings.Contains(source, "/") && (c.result == nil || len(runtimeCheckIndexes(c.result, statement)) == 0) {
		possibleFailure := false
		policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
		syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
		model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, _ model.FormattedExpressionRole) {
			possibleFailure = possibleFailure || strings.Contains(expression, "%") || strings.Contains(strings.ToUpper(expression), "GETBIT") ||
				c.result == nil && strings.ContainsAny(expression, "(:")
		})
		if !possibleFailure {
			return false
		}
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	body, fieldStates, fieldValid, revisions, ok := c.formattedRuntimeBody(at, node, state, source, arena)
	if !ok {
		return false
	}
	type completedField struct {
		source   string
		revision uint64
	}
	completed := make(map[completedField]bool)
	type verifiedValue struct {
		value flowvalue.Value
		valid bool
	}
	divisors := make(map[completedField]verifiedValue)
	completedGeneratedField := false
	for i, part := range body.Parts {
		if i >= len(fieldValid) || !fieldValid[i] {
			return false
		}
		fieldState := cloneSequentialDiagnosticState(fieldStates[i])
		for _, expression := range []string{part.Value, part.Width} {
			if expression == "" {
				continue
			}
			key := completedField{source: expression, revision: revisions[i]}
			if fieldState.revision == 0 && completed[key] {
				continue
			}
			operand := flowir.NewOperandIRIn(arena, expression)
			if !operand.Parsed {
				return false
			}
			if strings.Contains(expression, `@"`) {
				inner, _, found := c.formattedPaddingExpression(at, node, operand, fieldState, ir.NamePolicy(), 0)
				if found && c.reportFormattedSourceFailure(at, node, fieldState, inner, depth+1) {
					return true
				}
			}
			if root, ok := operand.Node(); ok && root.Kind == model.ExprCall &&
				flowir.FunctionReferenceName(c.namePolicy, arena.SymbolValue(root.Symbol())) == "STRFORM" &&
				floweval.BuiltinAvailableInState("STRFORM", fieldState) && !flowcertificate.AbstractBuiltinShadowed(fieldState, "STRFORM") {
				if i+1 < len(fieldValid) && fieldValid[i+1] {
					completedGeneratedField = true
					continue
				}
				if c.result != nil {
					c.stopFormattedRuntimeChecks(statement, -1)
					return true
				}
				return false
			}
			if root, ok := operand.Node(); ok && root.Kind == model.ExprBinary && (arena.SymbolValue(root.Symbol()) == "/" || arena.SymbolValue(root.Symbol()) == "%") && fieldState.revision == 0 {
				left, right := arena.NodeAt(root.Left), arena.NodeAt(root.Right)
				if left.Kind == model.ExprInteger && right.Kind == model.ExprName {
					divisor := operand.Subexpression(root.Right)
					divisorKey := completedField{source: divisor.Source(), revision: revisions[i]}
					result, cached := divisors[divisorKey]
					if !cached {
						result.value, result.valid = c.verifiedRuntimeOperand(at, statement, divisor, fieldState)
						divisors[divisorKey] = result
					}
					if result.valid && result.value.Known() && (result.value.Max < 0 || result.value.Min > 0) &&
						(left.Integer() != math.MinInt || result.value.Min > -1 || result.value.Max < -1) {
						completed[key] = true
						continue
					}
				}
			}
			if floweval.ExpressionHasUnsafeCall(arena, operand.Expression, fieldState) && c.advanceFormattedCall(node, operand, fieldState) {
				continue
			}
			if floweval.ExpressionHasStateMutation(arena, operand.Expression) {
				if c.result != nil {
					if index, _, ordered := c.formattedFirstFailure(at, node, operand, fieldState); ordered && index >= 0 {
						c.stopFormattedRuntimeChecks(statement, index)
						return true
					}
				}
				value, _, verified := c.verifiedFormattedIncrement(at, statement, operand, fieldState)
				if !verified {
					return false
				}
				var memo *floweval.AbstractEvaluationMemo
				actual := applySequentialDiagnosticExpression(arena, operand.Expression, fieldState, &memo, c.runtimeProof, statement)
				if !flowvalue.SameProofValue(value, actual) {
					return false
				}
				continue
			}
			index, definite, ordered := -1, false, false
			if c.result != nil {
				index, definite, ordered = c.formattedFirstFailure(at, node, operand, fieldState)
			}

			if ordered && index >= 0 {
				c.stopFormattedRuntimeChecks(statement, index)
				return true
			}
			if !ordered {
				definite, _ = floweval.DivisionRiskStateID(arena, operand.Expression, floweval.Context{
					Reader: fieldState, RuntimeProof: c.runtimeProof, Statement: statement,
				})
			}
			if definite {
				ref := flowir.ExprRef{Arena: arena, ID: operand.Expression}
				if !c.FactLineage().VerifyExpression(at, ref) {
					return false
				}
				certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, fieldState, operand.Source(),
					flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
				if !flowcertificate.CertificateHasZeroDivision(certificate) {
					return false
				}
				if c.result != nil {
					c.ReportAbstractZeroDivisor(node, []flowir.OperandIR{operand}, fieldState, true, false, 0)
					c.stopFormattedRuntimeChecks(statement, -1)
					return true
				}
				return c.retainFormattedZero(at, node, operand, fieldState)
			}
			if c.result != nil {
				if index := c.formattedOperandFailure(ir, statement, expression); index >= 0 {
					c.stopFormattedRuntimeChecks(statement, index)
					return true
				}
			} else {
				if arithmetic, _ := arithmeticFaultCandidate(operand); arithmetic {
					if failure, _ := c.arithmeticFailure(at, node, operand, fieldState); failure != pkexpr.NoArithmeticFailure {
						return true
					}
				}
				if c.valueArrayFault(at, node, operand, fieldState) {
					return true
				}
			}
			if _, ok := c.verifiedRuntimeOperand(at, statement, operand, fieldState); !ok {
				isString, known := c.formattedOperandStringType(operand, fieldState, 0, node)
				if !known || !c.formattedFieldCompletes(at, node, operand, fieldState, isString) {
					return false
				}
			}
			if fieldState.revision == 0 {
				completed[key] = true
			}
		}
	}
	if completedGeneratedField && c.result != nil {
		c.stopFormattedRuntimeChecks(statement, -1)
		return true
	}
	return false
}

func (c abstractCheckContext) formattedOperandFailure(ir flowir.Statement, statement model.StatementID, source string) int {
	if ir.Model == nil {
		return -1
	}
	record := ir.Model.Reader.StatementRef(statement)
	if record == nil {
		return -1
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return -1
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := c.result.RuntimeChecks[index]
		if check.OnConstruction || check.Suppressed || check.Unreachable || check.Site == 0 || int(check.Site) > len(calls) {
			continue
		}
		call := ir.Model.Reader.Text(calls[check.Site-1].Text)
		if call != "" && strings.TrimSpace(source) == strings.TrimSpace(call) {
			return index
		}
	}
	return -1
}

func (c abstractCheckContext) stopFormattedRuntimeChecks(statement model.StatementID, keep int) {
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		if index != keep && !check.OnConstruction {
			check.Unreachable = true
		}
	}
}
