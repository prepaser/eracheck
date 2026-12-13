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
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (c abstractCheckContext) generatedFormattedBody(at int, node flowcfg.Node, state flowstate.Reader, unknown *bool, bodyState *flowstate.Reader) (string, bool) {
	defer func() { *bodyState = state }()
	ir := flowcfg.CfgNodeIR(node)
	if flowir.PrintFormStringCommand(node.Command()) {
		operands := ordinaryPrintedOperands(ir)
		if len(operands) != 1 || !operands[0].Parsed {
			return "", false
		}
		value, verified := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), operands[0], state)
		if !verified || value.Kind != flowvalue.StringValue || strings.Contains(value.Text, `\`) {
			return "", false
		}
		return value.Text, true
	}
	if !strings.Contains(strings.ToUpper(ir.Statement().Text), "STRFORM") {
		return "", false
	}
	var operand flowir.OperandIR
	wantString := false
	wantNumeric := false
	generatedField := func(source string, arena *flowir.Arena) (flowir.OperandIR, bool) {
		if !c.generatedFormattedSourceConstructs(node, source, arena, state) {
			return flowir.OperandIR{}, false
		}
		selection := c.selectFormattedBody(at, node, state, source, arena)
		if !selection.complete {
			return flowir.OperandIR{}, false
		}
		body := model.ParseFormattedBody(selection.source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
		if !body.Complete || body.Invalid || body.Triple {
			return flowir.OperandIR{}, false
		}
		for i, part := range body.Parts {
			if i >= len(selection.valid) || !selection.valid[i] {
				return flowir.OperandIR{}, false
			}
			if !part.Numeric && strings.Contains(strings.ToUpper(part.Value), "STRFORM") {
				if i+1 < len(selection.valid) && selection.valid[i+1] {
					continue
				}
				state = selection.states[i]
				field := flowir.NewOperandIRIn(arena, part.Value)
				return field, field.Parsed
			}
		}
		return flowir.OperandIR{}, false
	}
	if node.RawStringAssignment || contracts.FormattedArguments(node.Command()) {
		source, ok := c.formattedPaddingSource(at, node, state)
		if !ok {
			return "", false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = c.namePolicy
		policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
		syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
		model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, _ model.FormattedExpressionRole) {
			state = c.seedGeneratedOperand(at, node, state, flowir.NewOperandIRIn(arena, expression), syntax, arena)
		})
		operand, ok = generatedField(source, arena)
		if !ok {
			return "", false
		}
		wantString = true
	} else if assignment, ok := ir.CachedAssignment(); ok {
		if assignment.Operator != "'=" && assignment.Operator != "=" {
			return "", false
		}
		target, parsed := assignment.Target.Node()
		isString, known := c.operandStringType(assignment.Target, state)
		if !parsed || target.Kind != model.ExprName || !known || isString != (assignment.Operator == "'=") {
			return "", false
		}
		operand = assignment.Value
		wantString, wantNumeric = isString, !isString
	} else if flowir.PrintStringExpressionCommand(node.Command()) || flowir.PrintValueCommand(node.Command()) {
		operands := ordinaryPrintedOperands(ir)
		if len(operands) == 0 {
			return "", false
		}
		policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
		syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = c.namePolicy
		for _, candidate := range operands {
			state = c.seedGeneratedOperand(at, node, state, candidate, syntax, arena)
		}
		for _, candidate := range operands {
			if candidate.Parsed && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, candidate, state)) {
				return "", false
			}
		}
		for i, candidate := range operands {
			if i == 0 || strings.Contains(strings.ToUpper(candidate.Source()), "STRFORM") {
				operand = candidate
				if strings.Contains(strings.ToUpper(candidate.Source()), "STRFORM") {
					for j, sibling := range operands {
						if j == i || c.printOperandsConstruct(at, node, []flowir.OperandIR{sibling}, state) {
							continue
						}
						if !strings.Contains(strings.ToUpper(sibling.Source()), "STRFORM") || !c.formattedOperandConstructs(node, sibling, state) ||
							!pkexpr.VerifySourceExpression(sibling.Source(), c.printOperandCertificate(node, sibling, state)) {
							return "", false
						}
					}
					if i+1 < len(operands) && c.printOperandCompletes(at, node, candidate, state) {
						sequential := cloneSequentialDiagnosticState(state)
						if c.advanceFormattedPrintOperand(at, node, candidate, sequential) {
							state = sequential
						}
						continue
					}
					break
				}
			}
			if floweval.ExpressionHasStateMutation(candidate.Arena, candidate.Expression) ||
				floweval.ExpressionHasUnsafeCall(candidate.Arena, candidate.Expression, state) || !c.printOperandCompletes(at, node, candidate, state) {
				return "", false
			}
		}
		wantString = flowir.PrintStringExpressionCommand(node.Command())
	} else if node.Command() == "IF" || node.Command() == "SIF" || node.Command() == "ELSEIF" || node.Command() == "WHILE" {
		operand = ir.CachedExpression()
		wantNumeric = true
	} else {
		return "", false
	}
	if root, ok := operand.Node(); ok && root.Kind == model.ExprString && root.FormattedDynamic() && root.FormattedSource() != 0 {
		source := operand.Arena.SymbolValue(root.FormattedSource())
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = c.namePolicy
		operand, ok = generatedField(source, arena)
		if !ok {
			return "", false
		}
	}
	if wantString || wantNumeric {
		isString, known := c.formattedOperandStringType(operand, state, 0, node)
		if !known || isString != wantString {
			return "", false
		}
	}
	wrapped := false
	for range 32 {
		call, ok := operand.Node()
		if !ok {
			return "", false
		}
		if call.Kind == model.ExprBinary && operand.Arena.SymbolValue(call.Symbol()) == "+" {
			left := operand.Subexpression(call.Left)
			right := operand.Subexpression(call.Right)
			leftString, leftKnown := c.formattedOperandStringType(left, state, 0, node)
			rightString, rightKnown := c.formattedOperandStringType(right, state, 0, node)
			if !leftKnown || !rightKnown || !leftString || !rightString {
				return "", false
			}
			if strings.Contains(strings.ToUpper(left.Source()), "STRFORM") {
				sequential := cloneSequentialDiagnosticState(state)
				if c.advanceFormattedPrintOperand(at, node, left, sequential) {
					state, operand = sequential, right
					continue
				}
				operand = left
				continue
			}
			if _, complete := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), left, state); !complete {
				return "", false
			}
			operand = right
			continue
		}
		if call.Kind == model.ExprConditional {
			left, leftKnown := c.formattedOperandStringType(operand.Subexpression(call.Right), state, 0, node)
			right, rightKnown := c.formattedOperandStringType(operand.Subexpression(call.Third), state, 0, node)
			value, verified := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), operand.Subexpression(call.Left), state)
			if !leftKnown || !rightKnown || left != right || !verified || !value.IsConstant() {
				return "", false
			}
			selected := call.Third
			if value.Min != 0 {
				selected = call.Right
			}
			operand = operand.Subexpression(selected)
			continue
		}
		if call.Kind != model.ExprCall || call.Count == 0 {
			return "", false
		}
		name := flowir.FunctionReferenceName(ir.NamePolicy(), operand.Arena.SymbolValue(call.Symbol()))
		if !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) || ir.Model != nil && ir.MetadataBuiltinShadowed(name) {
			return "", false
		}
		arg := operand.Subexpression(operand.Arena.ArgumentAt(int(call.Left)))
		if (name == "SUBSTRING" || name == "SUBSTRINGU") && call.Count <= 3 {
			if !c.formattedOperandConstructs(node, operand, state) || !pkexpr.VerifySourceExpression(operand.Source(), c.printOperandCertificate(node, operand, state)) {
				return "", false
			}
			operand = arg
			continue
		}
		if call.Count != 1 {
			return "", false
		}
		if name == "STRLENS" || name == "STRLENSU" {
			if wrapped {
				return "", false
			}
			wrapped = true
			operand = arg
			continue
		}
		if name != "STRFORM" {
			return "", false
		}
		if !wrapped && wantNumeric || wrapped && wantString {
			return "", false
		}
		root, ok := arg.Node()
		if !ok {
			return "", false
		}
		if root.Kind == model.ExprName {
			certificate := c.printOperandCertificate(node, operand, state)
			if !pkexpr.VerifySourceExpression(operand.Source(), certificate) {
				return "", false
			}
			value, verified := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), arg, state)
			if !verified || value.Kind != flowvalue.StringValue {
				*unknown = c.formattedFieldCompletes(at, node, arg, state, true)
			}
			return value.Text, verified && value.Kind == flowvalue.StringValue
		}
		if root.Kind != model.ExprString {
			return "", false
		}
		if !root.FormattedDynamic() {
			certificate := c.printOperandCertificate(node, operand, state)
			if !pkexpr.VerifySourceExpression(operand.Source(), certificate) {
				return "", false
			}
			return arg.Arena.SymbolValue(root.Symbol()), true
		}
		source := arg.Arena.SymbolValue(root.FormattedSource())
		if len(source) < 3 || source[0] != '%' || source[len(source)-1] != '%' || strings.Count(source, "%") != 2 {
			return "", false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = ir.NamePolicy()
		field := flowir.NewOperandIRIn(arena, source[1:len(source)-1])
		fieldNode, parsed := field.Node()
		if !parsed || fieldNode.Kind != model.ExprName {
			return "", false
		}
		value, verified := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), field, state)
		if !verified || value.Kind != flowvalue.StringValue {
			*unknown = c.formattedFieldCompletes(at, node, field, state, true)
		}
		return value.Text, verified && value.Kind == flowvalue.StringValue
	}
	return "", false
}

func (c abstractCheckContext) seedGeneratedOperand(at int, node flowcfg.Node, state flowstate.Reader, operand flowir.OperandIR, syntax model.SyntaxPolicy, arena *flowir.Arena) flowstate.Reader {
	if !operand.Parsed || !strings.Contains(strings.ToUpper(operand.Source()), "STRFORM") {
		return state
	}
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		name := flowir.FunctionReferenceName(c.namePolicy, operand.Arena.SymbolValue(call.Symbol()))
		ir := flowcfg.CfgNodeIR(node)
		if name != "STRFORM" || call.Count != 1 || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) || ir.Model != nil && ir.MetadataBuiltinShadowed(name) {
			return
		}
		argument := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(call.Left)))
		if argument.Kind == model.ExprString && !argument.FormattedDynamic() {
			state = c.generatedFormattedInputFacts(at, ir, state, operand.Arena.SymbolValue(argument.Symbol()), syntax, arena)
		}
	})
	return state
}

func (c abstractCheckContext) generatedFormattedSourceConstructs(node flowcfg.Node, source string, arena *flowir.Arena, state flowstate.Reader) bool {
	body := model.ParseFormattedBody(source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
	if body.Invalid {
		return false
	}
	for _, part := range body.Parts {
		for index, expression := range []string{part.Value, part.Width} {
			if expression == "" {
				if index == 0 {
					return false
				}
				continue
			}
			fragment := flowir.NewOperandIRIn(arena, expression)
			if !fragment.Parsed || !c.formattedOperandConstructs(node, fragment, state) || floweval.LoadTimeKnownNonDivisionFailure(arena, fragment.Expression, state) {
				return false
			}
			isString, known := c.formattedOperandStringType(fragment, state, 0, node)
			if known && isString != (index == 0 && !part.Numeric) {
				return false
			}
		}
	}
	return true
}

func (c abstractCheckContext) reportGeneratedFormattedFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.reportRetainedFormattedFailure(at, node) {
		return true
	}
	if c.runtimeProof == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	unknown := false
	var bodyState flowstate.Reader
	source, ok := c.generatedFormattedBody(at, node, state, &unknown, &bodyState)
	if !ok {
		if unknown && !c.formattedConstructionFails(at, node, state) {
			if c.result == nil {
				return false
			}
			c.stopFormattedRuntimeChecks(model.StatementID(flowcfg.CfgNodeIR(node).Index()), -1)
			return true
		}
		return false
	}
	if !strings.ContainsAny(source, "{%") {
		return false
	}
	state = bodyState
	if c.formattedConstructionFails(at, node, state) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	statement := model.StatementID(ir.Index())
	block := func() bool {
		if c.result == nil {
			return false
		}
		c.stopFormattedRuntimeChecks(statement, -1)
		return true
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	state = c.generatedFormattedInputFacts(at, ir, state, source, syntax, arena)
	valid := true
	model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, role model.FormattedExpressionRole) {
		operand := flowir.NewOperandIRIn(arena, expression)
		if !operand.Parsed || strings.Contains(expression, "(") && floweval.LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state) {
			valid = false
			return
		}
		isString, known := c.formattedOperandStringType(operand, state, 0, node)
		if !known || isString != (role == model.FormattedStringValue) {
			valid = false
		}
	})
	if !valid {
		return block()
	}
	selection := c.selectFormattedBody(at, node, state, source, arena)
	body := model.ParseFormattedBody(selection.source, model.NamePolicy{})
	if !selection.complete || !body.Complete || body.Invalid || body.Triple || len(body.Parts) != len(selection.states) {
		return block()
	}
	for i, part := range body.Parts {
		if i >= len(selection.valid) || !selection.valid[i] {
			return block()
		}
		fieldState := cloneSequentialDiagnosticState(selection.states[i])
		for index, expression := range []string{part.Value, part.Width} {
			if expression == "" {
				continue
			}
			operand := flowir.NewOperandIRIn(arena, expression)
			if !operand.Parsed {
				return block()
			}
			if floweval.ExpressionHasStateMutation(arena, operand.Expression) {
				ref := flowir.ExprRef{Arena: arena, ID: operand.Expression}
				definite, _ := floweval.DivisionRiskStateID(arena, operand.Expression, floweval.Context{Reader: fieldState, RuntimeProof: c.runtimeProof, Statement: statement})
				if definite && c.FactLineage().VerifyExpression(at, ref) {
					certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, fieldState, operand.Source(),
						flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
					if flowcertificate.CertificateHasZeroDivision(certificate) {
						if c.result != nil {
							c.ReportAbstractZeroDivisor(node, []flowir.OperandIR{operand}, fieldState, true, false, 0)
							c.stopFormattedRuntimeChecks(statement, -1)
						}
						if c.result == nil {
							return c.retainFormattedZero(at, node, operand, fieldState)
						}
						return true
					}
				}
				value, _, verified := c.verifiedFormattedIncrement(at, statement, operand, fieldState)
				if !verified {
					return block()
				}
				var memo *floweval.AbstractEvaluationMemo
				actual := applySequentialDiagnosticExpression(arena, operand.Expression, fieldState, &memo, c.runtimeProof, statement)
				if !flowvalue.SameProofValue(value, actual) {
					return block()
				}
				if index == 1 && part.Numeric && value.IsConstant() && int32(value.Min) < 0 {
					if c.result != nil {
						AddCandidates(c.result, []model.DiagnosticCandidate{{At: model.Location(node.Location()), Code: "ERA156", Message: "numeric formatted width narrows to a negative value"}})
						c.stopFormattedRuntimeChecks(statement, -1)
					}
					if c.result == nil {
						return c.retainFormattedWidth(at, operand.Source(), value.Min)
					}
					return true
				}
				continue
			}
			if selection.revisions[i] == 0 {
				if root, ok := operand.Node(); ok && root.Kind == model.ExprBinary && (arena.SymbolValue(root.Symbol()) == "/" || arena.SymbolValue(root.Symbol()) == "%") {
					divisor := operand.Subexpression(root.Right)
					if name, ok := divisor.Node(); ok && name.Kind == model.ExprName {
						fact := flowvalue.StateFactNameWithOwner(ir.NamePolicy(), arena.SymbolValue(name.Symbol()), c.functionName)
						if _, found := fieldState.LookupFact(flowstate.NewFactKey(fact)); !found && c.FactLineage().VerifyOrigin(at, fact, flowvalue.Constant(0)) {
							fieldState.SetFact(flowstate.NewFactKey(fact), flowvalue.Constant(0))
						}
					}
				}
			}
			definite, _ := floweval.DivisionRiskStateID(arena, operand.Expression, floweval.Context{Reader: fieldState, RuntimeProof: c.runtimeProof, Statement: statement})
			if definite {
				ref := flowir.ExprRef{Arena: arena, ID: operand.Expression}
				if !c.FactLineage().VerifyExpression(at, ref) {
					return block()
				}
				certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, fieldState, operand.Source(),
					flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
				if !flowcertificate.CertificateHasZeroDivision(certificate) {
					return block()
				}
				if c.result != nil {
					c.ReportAbstractZeroDivisor(node, []flowir.OperandIR{operand}, fieldState, true, false, 0)
					c.stopFormattedRuntimeChecks(statement, -1)
				}
				if c.result == nil {
					return c.retainFormattedZero(at, node, operand, fieldState)
				}
				return true
			}
			value, verified := c.verifiedRuntimeOperand(at, statement, operand, fieldState)
			if !verified {
				if index == 1 && part.Numeric {
					return block()
				}
				isString, known := c.formattedOperandStringType(operand, fieldState, 0, node)
				if !known || !c.formattedFieldCompletes(at, node, operand, fieldState, isString) {
					return block()
				}
			} else if index == 1 && part.Numeric {
				if !value.IsConstant() {
					return block()
				}
				if int32(value.Min) < 0 {
					if c.result != nil {
						AddCandidates(c.result, []model.DiagnosticCandidate{{At: model.Location(node.Location()), Code: "ERA156", Message: "numeric formatted width narrows to a negative value"}})
						c.stopFormattedRuntimeChecks(statement, -1)
					}
					if c.result == nil {
						return c.retainFormattedWidth(at, operand.Source(), value.Min)
					}
					return true
				}
			}
		}
	}
	return false
}

func (c abstractCheckContext) generatedFormattedInputFacts(at int, ir flowir.Statement, state flowstate.Reader, source string, syntax model.SyntaxPolicy, arena *flowir.Arena) flowstate.Reader {
	needed := make(map[string]bool)
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if !arena.Contains(id) {
			return
		}
		current := arena.NodeAt(id)
		if current.Kind == model.ExprName {
			name := flowvalue.StateFactNameWithOwner(ir.NamePolicy(), arena.SymbolValue(current.Symbol()), c.functionName)
			if name != "" {
				if value, found := state.LookupFact(flowstate.NewFactKey(name)); !found || !value.Tracked() {
					needed[name] = true
				}
			}
			return
		}
		switch current.Kind {
		case model.ExprUnary:
			visit(current.Left)
		case model.ExprBinary:
			visit(current.Left)
			visit(current.Right)
		case model.ExprConditional:
			visit(current.Left)
			visit(current.Right)
			visit(current.Third)
		case model.ExprCall, model.ExprArray:
			for _, arg := range arena.ArgSpan(current.Left, current.Count) {
				visit(arg)
			}
		}
	}
	model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, _ model.FormattedExpressionRole) {
		operand := flowir.NewOperandIRIn(arena, expression)
		if operand.Parsed {
			visit(operand.Expression)
		}
	})
	if len(needed) == 0 {
		return state
	}
	var seeded *sequentialDiagnosticState
	for i := at - 1; i >= 0 && len(needed) != 0; i-- {
		previous := c.nodes[i]
		if previous.Kind() == model.StatementFunction {
			break
		}
		assignment, ok := flowcfg.CfgNodeIR(previous).CachedAssignment()
		if !ok || assignment.Operator != "=" || !assignment.Value.Parsed {
			continue
		}
		target, ok := assignment.Target.Node()
		if !ok || target.Kind != model.ExprName {
			continue
		}
		name := flowvalue.StateFactNameWithOwner(ir.NamePolicy(), assignment.Target.Arena.SymbolValue(target.Symbol()), c.functionName)
		if !needed[name] {
			continue
		}
		value, known := flowir.EvalConstID(assignment.Value.Arena, assignment.Value.Expression, nil)
		if !known || !c.FactLineage().VerifyOrigin(at, name, flowvalue.Constant(value)) {
			continue
		}
		if seeded == nil {
			seeded = cloneSequentialDiagnosticState(state)
		}
		seeded.SetFact(flowstate.NewFactKey(name), flowvalue.Constant(value))
		delete(needed, name)
	}
	if seeded != nil {
		return seeded
	}
	return state
}
