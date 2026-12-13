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
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (c abstractCheckContext) reportComputedFormattedPadding(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	if text := ir.Statement().Text; (!strings.Contains(text, "{") || !strings.Contains(text, ",")) && !strings.Contains(strings.ToUpper(text), "STRFORM") {
		return false
	}
	for _, operand := range ordinaryPrintedOperands(ir) {
		if operand.Parsed && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, operand, state)) {
			return false
		}
	}
	source, ok := c.formattedPaddingSource(at, node, state)
	if !ok || !strings.Contains(source, "{") || !strings.Contains(source, ",") {
		return false
	}
	parsed := model.ParseFormattedBody(source, model.NamePolicy{Variables: model.NameMatch(c.namePolicy.Effective().Variables)})
	if parsed.Complete && !parsed.Invalid && !parsed.Triple {
		possible := false
		for _, part := range parsed.Parts {
			if !part.Numeric || part.Width == "" {
				continue
			}
			width, constant := flowir.EvalConstExpr(part.Width, nil)
			if !constant || int32(width) < 0 {
				possible = true
				break
			}
		}
		if !possible {
			return false
		}
	}
	statement := model.StatementID(ir.Index())
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		candidate := c.result.RuntimeChecks[index].Candidate
		if candidate.Code == "ERA156" && candidate.Message == "numeric formatted width narrows to a negative value" {
			return false
		}
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	report := func() bool {
		if c.result != nil {
			AddCandidates(c.result, []model.DiagnosticCandidate{{At: model.Location(node.Location()), Code: "ERA156", Message: "numeric formatted width narrows to a negative value"}})
			c.stopFormattedRuntimeChecks(statement, -1)
		}
		return true
	}
	body, fieldStates, fieldValid, _, ok := c.formattedRuntimeBody(at, node, state, source, arena)
	if !ok {
		return false
	}
	mayFail := false
	for i, part := range body.Parts {
		if i >= len(fieldValid) || !fieldValid[i] {
			break
		}
		if !part.Numeric || part.Width == "" {
			continue
		}
		value := flowir.NewOperandIRIn(arena, part.Value)
		operand := flowir.NewOperandIRIn(arena, part.Width)
		if value.Parsed && floweval.ExpressionHasStateMutation(value.Arena, value.Expression) ||
			operand.Parsed && floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
			mayFail = true
			break
		}
		if operand.Parsed {
			width := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, fieldStates[i], c.runtimeProof, statement)
			if width.IsConstant() && int32(width.Min) < 0 {
				mayFail = true
				break
			}
		}
	}
	if !mayFail {
		return false
	}
	for i, part := range body.Parts {
		if i >= len(fieldValid) || !fieldValid[i] {
			return false
		}
		fieldState := fieldStates[i]
		if c.formattedIncrementWidthFails(at, statement, part, arena, fieldState) {
			return report()
		}
		sequential := cloneSequentialDiagnosticState(fieldState)
		operand := flowir.NewOperandIRIn(arena, part.Value)
		if operand.Parsed && floweval.ExpressionHasUnsafeCall(arena, operand.Expression, sequential) &&
			c.advanceFormattedCall(node, operand, sequential) {
			if !part.Numeric {
				return false
			}
		} else if operand.Parsed && floweval.ExpressionHasStateMutation(arena, operand.Expression) {
			value, _, verified := c.verifiedFormattedIncrement(at, statement, operand, sequential)
			if !verified || !part.Numeric || !value.Known() {
				return false
			}
			var memo *floweval.AbstractEvaluationMemo
			actual := applySequentialDiagnosticExpression(arena, operand.Expression, sequential, &memo, c.runtimeProof, statement)
			if !flowvalue.SameProofValue(value, actual) {
				return false
			}
		} else {
			value, ok := c.verifiedRuntimeOperand(at, statement, operand, sequential)
			if !ok || part.Numeric && !value.Known() || !part.Numeric && value.Kind != flowvalue.StringValue {
				if !c.formattedFieldCompletes(at, node, operand, sequential, !part.Numeric) {
					return false
				}
			}
		}
		if part.Width == "" {
			continue
		}
		width, ok := c.verifiedRuntimeOperand(at, statement, flowir.NewOperandIRIn(arena, part.Width), sequential)
		if !ok || !width.IsConstant() {
			return false
		}
		if part.Numeric && int32(width.Min) < 0 {
			return report()
		}
	}
	return false
}

func (c abstractCheckContext) formattedRuntimeBody(at int, node flowcfg.Node, state flowstate.Reader, source string, arena *flowir.Arena) (model.FormattedBody, []flowstate.Reader, []bool, []uint64, bool) {
	body, selection, ok := c.formattedRuntimeBodySelection(at, node, state, source, arena)
	return body, selection.states, selection.valid, selection.revisions, ok
}

func (c abstractCheckContext) formattedRuntimeBodySelection(at int, node flowcfg.Node, state flowstate.Reader, source string, arena *flowir.Arena) (model.FormattedBody, formattedSelection, bool) {
	valid := true
	policy := flowcfg.CfgNodeSyntaxPolicy(node).Effective()
	syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive, Markers: model.SourceMarkerMode(policy.Markers), Debug: policy.Debug}
	model.WalkFormattedBodyDirectExpressions(source, syntax, func(expression string, role model.FormattedExpressionRole) {
		operand := flowir.NewOperandIRIn(arena, expression)
		if !operand.Parsed ||
			strings.ContainsAny(expression, "/%") && floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, state) ||
			strings.Contains(expression, "(") && floweval.LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state) {
			valid = false
			return
		}
		isString, known := c.formattedOperandStringType(operand, state, 0, node)
		if !known || isString != (role == model.FormattedStringValue) {
			valid = false
		}
	})
	if !valid {
		return model.FormattedBody{}, formattedSelection{}, false
	}
	selection := c.selectFormattedBody(at, node, state, source, arena)
	body := model.ParseFormattedBody(selection.source, model.NamePolicy{})
	if !body.Complete || body.Invalid || body.Triple || len(body.Parts) != len(selection.states) {
		return model.FormattedBody{}, formattedSelection{}, false
	}
	return body, selection, true
}

func (c abstractCheckContext) formattedIncrementWidthFails(at int, statement model.StatementID, part model.FormattedPart, arena *flowir.Arena, state flowstate.Reader) bool {
	if !part.Numeric || part.Width == "" {
		return false
	}
	value := flowir.NewOperandIRIn(arena, part.Value)
	width := flowir.NewOperandIRIn(arena, part.Width)
	valueNode, valueOK := value.Node()
	widthNode, widthOK := width.Node()
	if !valueOK || !widthOK {
		return false
	}
	if widthNode.Kind == model.ExprUnary && floweval.IsIncrementOperator(arena.SymbolValue(widthNode.Symbol())) {
		sequential := cloneSequentialDiagnosticState(state)
		if valueNode.Kind == model.ExprUnary && floweval.IsIncrementOperator(arena.SymbolValue(valueNode.Symbol())) {
			prior, _, ok := c.verifiedFormattedIncrement(at, statement, value, sequential)
			if !ok {
				return false
			}
			var memo *floweval.AbstractEvaluationMemo
			actual := applySequentialDiagnosticExpression(arena, value.Expression, sequential, &memo, c.runtimeProof, statement)
			if !flowvalue.SameProofValue(prior, actual) {
				return false
			}
		} else {
			prior, ok := c.verifiedRuntimeOperand(at, statement, value, sequential)
			if !ok || !prior.Known() {
				return false
			}
		}
		result, _, ok := c.verifiedFormattedIncrement(at, statement, width, sequential)
		return ok && result.IsConstant() && int32(result.Min) < 0
	}
	if valueNode.Kind != model.ExprUnary || !floweval.IsIncrementOperator(arena.SymbolValue(valueNode.Symbol())) || widthNode.Kind != model.ExprName {
		return false
	}
	target := arena.NodeAt(valueNode.Left)
	if target.Kind != model.ExprName || !c.namePolicy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), arena.SymbolValue(widthNode.Symbol())) {
		return false
	}
	_, next, ok := c.verifiedFormattedIncrement(at, statement, value, state)
	return ok && next.IsConstant() && int32(next.Min) < 0
}

func (c abstractCheckContext) verifiedFormattedIncrement(at int, statement model.StatementID, operand flowir.OperandIR, state flowstate.Reader) (flowvalue.Value, flowvalue.Value, bool) {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprUnary {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	target := operand.Subexpression(node.Left)
	targetNode, ok := target.Node()
	if !ok || targetNode.Kind != model.ExprName {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	prior, ok := c.verifiedRuntimeOperand(at, statement, target, state)
	if !ok || !prior.IsConstant() {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	delta := 1
	switch operand.Arena.SymbolValue(node.Symbol()) {
	case "++", "++post":
	case "--", "--post":
		delta = -1
	default:
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	next, ok := flowir.AddChecked(prior.Min, delta)
	if !ok {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	result, valid, _ := verifyProofCertificateWithFailure(certificate)
	if !valid || !result.IsConstant() || !pkexpr.CertificatePrefixCompletes(flowcertificate.KernelProofCertificate(certificate), certificate.Root) {
		return flowvalue.Unknown(), flowvalue.Unknown(), false
	}
	return result, flowvalue.Constant(next), true
}

func (c abstractCheckContext) formattedPaddingSource(at int, node flowcfg.Node, state flowstate.Reader) (string, bool) {
	ir := flowcfg.CfgNodeIR(node)
	statement := ir.Statement()
	if node.RawStringAssignment {
		equal := flowir.AssignmentEqual(statement.Text)
		if equal >= 0 {
			return statement.Text[equal+1:], true
		}
		return "", false
	}
	if contracts.FormattedArguments(node.Command()) {
		return statement.Operands, true
	}
	var operand flowir.OperandIR
	var wantString bool
	if assignment, ok := ir.CachedAssignment(); ok {
		operand = assignment.Value
		var known bool
		wantString, known = c.operandStringType(assignment.Target, state)
		if !known {
			return "", false
		}
	} else if flowir.PrintStringExpressionCommand(node.Command()) || flowir.PrintValueCommand(node.Command()) {
		operands := ordinaryPrintedOperands(ir)
		if len(operands) > 1 {
			var bodies []string
			supported := true
			sequential := state
			completed := make(map[formattedCompletionKey]struct{})
			arena := flowir.AcquireExpressionScratch()
			defer flowir.ReleaseExpressionScratch(arena)
			arena.NamePolicy = c.namePolicy
			for i, current := range operands {
				body, isString, found := c.formattedPaddingExpression(at, node, current, sequential, ir.NamePolicy(), 0)
				if found && (flowir.PrintValueCommand(node.Command()) || isString) && formattedWrapperCompletes(current) {
					bodies = append(bodies, body)
					if i+1 < len(operands) {
						key := completionKey(body)
						if _, ok := completed[key]; !ok {
							selection := c.selectFormattedBody(at, node, sequential, body, arena)
							if !selection.complete || !selection.reliable {
								return strings.Join(bodies, " "), true
							}
							if selection.hadEffect {
								sequential = selection.final
								clear(completed)
							} else {
								completed[key] = struct{}{}
							}
						}
					}
					continue
				}
				root, parsed := current.Node()
				if parsed && (root.Kind == model.ExprInteger || root.Kind == model.ExprString && !root.FormattedDynamic()) {
					continue
				}
				supported = false
				break
			}
			if supported && len(bodies) != 0 {
				return strings.Join(bodies, " "), true
			}
			for _, current := range operands {
				body, isString, found := c.formattedPaddingExpression(at, node, current, state, ir.NamePolicy(), 0)
				if found && (flowir.PrintValueCommand(node.Command()) || isString) {
					return body, true
				}
				if _, complete := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), current, state); !complete {
					isString, known := c.formattedOperandStringType(current, state, 0, node)
					if !known || !c.formattedFieldCompletes(at, node, current, state, isString) {
						return "", false
					}
				}
			}
			return "", false
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		arena.NamePolicy = ir.NamePolicy()
		operand = flowir.NewOperandIRIn(arena, statement.Operands)
		wantString = flowir.PrintStringExpressionCommand(node.Command())
	} else if node.Command() == "IF" || node.Command() == "SIF" || node.Command() == "ELSEIF" || node.Command() == "WHILE" {
		operand = ir.CachedExpression()
	} else {
		return "", false
	}
	body, isString, ok := c.formattedPaddingExpression(at, node, operand, state, ir.NamePolicy(), 0)
	return body, ok && (flowir.PrintValueCommand(node.Command()) || isString == wantString)
}

func ordinaryPrintedOperands(ir flowir.Statement) []flowir.OperandIR {
	if operands := ir.CachedOperands().Slice(); len(operands) != 0 {
		return operands
	}
	arena := flowir.NewExprArena()
	arena.NamePolicy = ir.NamePolicy()
	cursor := flowir.NewTopLevelCursor(ir.Statement().Operands)
	var operands []flowir.OperandIR
	for {
		source, ok := cursor.Next()
		if !ok {
			return operands
		}
		operands = append(operands, flowir.NewOperandIRIn(arena, source))
	}
}

func (c abstractCheckContext) formattedPaddingExpression(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader, policy pkpolicy.NamePolicy, depth int) (string, bool, bool) {
	if depth >= 32 {
		return "", false, false
	}
	root, ok := operand.Node()
	if !ok {
		return "", false, false
	}
	switch root.Kind {
	case model.ExprString:
		if root.FormattedDynamic() && root.FormattedSource() != 0 {
			return operand.Arena.SymbolValue(root.FormattedSource()), true, true
		}
	case model.ExprUnary:
		if symbol := operand.Arena.SymbolValue(root.Symbol()); symbol == "+" || symbol == "-" || symbol == "~" || symbol == "!" {
			body, isString, ok := c.formattedPaddingExpression(at, node, operand.Subexpression(root.Left), state, policy, depth+1)
			return body, false, ok && !isString
		}
	case model.ExprBinary:
		op := operand.Arena.SymbolValue(root.Symbol())
		if contracts.BinaryFor(op).Lazy {
			left := operand.Subexpression(root.Left)
			if body, isString, ok := c.formattedPaddingExpression(at, node, left, state, policy, depth+1); ok && !isString {
				return body, false, true
			}
			value, ok := c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(node).Index()), left, state)
			if !ok || !value.IsConstant() {
				return "", false, false
			}
			if _, skipped := floweval.AbstractShortCircuitValue(value, op); skipped {
				return "", false, false
			}
			body, isString, ok := c.formattedPaddingExpression(at, node, operand.Subexpression(root.Right), state, policy, depth+1)
			return body, false, ok && !isString
		}
		switch op {
		case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>":
			if op == "+" {
				left := operand.Subexpression(root.Left)
				right := operand.Subexpression(root.Right)
				leftBody, leftString, leftFound := c.formattedPaddingExpression(at, node, left, state, policy, depth+1)
				rightState := state
				if leftFound && leftString && formattedWrapperCompletes(left) {
					var complete bool
					rightState, complete = c.formattedBodyCompletion(at, node, state, leftBody)
					if !complete {
						return leftBody, true, true
					}
				}
				rightBody, rightString, rightFound := c.formattedPaddingExpression(at, node, right, rightState, policy, depth+1)
				if leftFound && leftString && rightFound && rightString && formattedWrapperCompletes(left) && formattedWrapperCompletes(right) {
					return leftBody + " " + rightBody, true, true
				}
				if leftFound && leftString && formattedWrapperCompletes(left) && c.selectedPlainString(at, node, right, rightState) {
					return leftBody, true, true
				}
				if current, ok := right.Node(); ok && current.Kind == model.ExprString && !current.FormattedDynamic() {
					if leftFound && leftString {
						return leftBody, true, true
					}
				}
				if current, ok := left.Node(); ok && current.Kind == model.ExprString && !current.FormattedDynamic() {
					if rightFound && rightString {
						return rightBody, true, true
					}
				}
			}
			if right, known := flowir.EvalConstID(operand.Arena, root.Right, nil); known {
				if (op == "/" || op == "%") && right == 0 {
					return "", false, false
				}
				body, isString, ok := c.formattedPaddingExpression(at, node, operand.Subexpression(root.Left), state, policy, depth+1)
				if ok && !isString {
					return body, false, true
				}
			}
			if _, known := flowir.EvalConstID(operand.Arena, root.Left, nil); known {
				body, isString, ok := c.formattedPaddingExpression(at, node, operand.Subexpression(root.Right), state, policy, depth+1)
				if ok && !isString {
					return body, false, true
				}
			}
		}
	case model.ExprConditional:
		condition := operand.Subexpression(root.Left)
		value, ok := c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(node).Index()), condition, state)
		if !ok || !value.IsConstant() {
			return "", false, false
		}
		leftType, leftKnown := c.operandStringType(operand.Subexpression(root.Right), state)
		rightType, rightKnown := c.operandStringType(operand.Subexpression(root.Third), state)
		if !leftKnown || !rightKnown || leftType != rightType {
			return "", false, false
		}
		selected := root.Third
		if value.Min != 0 {
			selected = root.Right
		}
		return c.formattedPaddingExpression(at, node, operand.Subexpression(selected), state, policy, depth+1)
	case model.ExprCall:
		name := flowir.FunctionReferenceName(policy, operand.Arena.SymbolValue(root.Symbol()))
		ir := flowcfg.CfgNodeIR(node)
		if root.Count == 0 || flowcertificate.AbstractBuiltinShadowed(state, name) || ir.Model != nil && ir.MetadataBuiltinShadowed(name) || !floweval.BuiltinAvailableInState(name, state) {
			return "", false, false
		}
		argument := operand.Subexpression(operand.Arena.ArgumentAt(int(root.Left)))
		if name == "STRFORM" && root.Count == 1 {
			if inner, ok := argument.Node(); ok && (inner.Kind == model.ExprName || inner.Kind == model.ExprString && !inner.FormattedDynamic()) {
				value, verified := c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(node).Index()), argument, state)
				if verified && value.Kind == flowvalue.StringValue {
					return value.Text, true, true
				}
			}
		}
		body, isString, ok := c.formattedPaddingExpression(at, node, argument, state, policy, depth+1)
		if !ok {
			return "", false, false
		}
		switch name {
		case "STRLENS", "STRLENSU", "ISNUMERIC", "TOINT", "UNICODEBYTE":
			return body, false, isString && root.Count == 1
		case "STRFORM":
			if !isString || root.Count != 1 {
				return "", false, false
			}
			if len(body) >= 3 && body[0] == '%' && body[len(body)-1] == '%' && strings.Count(body, "%") == 2 {
				arena := flowir.AcquireExpressionScratch()
				defer flowir.ReleaseExpressionScratch(arena)
				arena.NamePolicy = policy
				inner := flowir.NewOperandIRIn(arena, body[1:len(body)-1])
				if field, parsed := inner.Node(); parsed && field.Kind == model.ExprName {
					value, verified := c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(node).Index()), inner, state)
					if verified && value.Kind == flowvalue.StringValue {
						return body + " " + value.Text, true, true
					}
				}
			}
			// Expose faults while evaluating the argument before STRFORM can reinterpret its value.
			if _, complete := c.formattedBodyCompletion(at, node, state, body); !complete {
				return body, true, true
			}
			return "", false, false
		case "ABS":
			return body, false, !isString && root.Count == 1
		case "TOSTR":
			return body, true, !isString && root.Count == 1
		case "STRFIND":
			return body, false, isString && root.Count >= 2 && root.Count <= 3
		case "SUBSTRINGU":
			return body, true, isString && root.Count <= 3
		}
	}
	return "", false, false
}

func (c abstractCheckContext) selectedPlainString(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	root, ok := operand.Node()
	if !ok || root.Kind != model.ExprConditional {
		return false
	}
	leftType, leftKnown := c.operandStringType(operand.Subexpression(root.Right), state)
	rightType, rightKnown := c.operandStringType(operand.Subexpression(root.Third), state)
	if !leftKnown || !rightKnown || !leftType || !rightType {
		return false
	}
	value, ok := c.verifiedRuntimeOperand(at, model.StatementID(flowcfg.CfgNodeIR(node).Index()), operand.Subexpression(root.Left), state)
	if !ok || !value.IsConstant() {
		return false
	}
	selected := root.Third
	if value.Min != 0 {
		selected = root.Right
	}
	branch, ok := operand.Subexpression(selected).Node()
	return ok && branch.Kind == model.ExprString && !branch.FormattedDynamic()
}

func (c abstractCheckContext) formattedBodyCompletion(at int, node flowcfg.Node, state flowstate.Reader, source string) (flowstate.Reader, bool) {
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	selection := c.selectFormattedBody(at, node, state, source, arena)
	return selection.final, selection.complete && selection.reliable
}

func formattedWrapperCompletes(operand flowir.OperandIR) bool {
	root, ok := operand.Node()
	if !ok {
		return false
	}
	switch root.Kind {
	case model.ExprString:
		return true
	case model.ExprUnary:
		op := operand.Arena.SymbolValue(root.Symbol())
		return (op == "+" || op == "-" || op == "~" || op == "!") && formattedWrapperCompletes(operand.Subexpression(root.Left))
	case model.ExprConditional:
		condition := operand.Subexpression(root.Left)
		current, ok := condition.Node()
		if !ok || current.Kind != model.ExprName && current.Kind != model.ExprInteger {
			return false
		}
		return formattedWrapperCompletes(operand.Subexpression(root.Right)) && formattedWrapperCompletes(operand.Subexpression(root.Third))
	case model.ExprInteger:
		return true
	case model.ExprBinary:
		op := operand.Arena.SymbolValue(root.Symbol())
		if op != "+" && op != "-" && op != "*" && op != "&" && op != "|" && op != "^" {
			return false
		}
		if _, ok := flowir.EvalConstID(operand.Arena, root.Left, nil); ok {
			return formattedWrapperCompletes(operand.Subexpression(root.Right))
		}
		if _, ok := flowir.EvalConstID(operand.Arena, root.Right, nil); ok {
			return formattedWrapperCompletes(operand.Subexpression(root.Left))
		}
		return op == "+" && formattedWrapperCompletes(operand.Subexpression(root.Left)) && formattedWrapperCompletes(operand.Subexpression(root.Right))
	case model.ExprCall:
		if root.Count != 1 {
			return false
		}
		name := strings.ToUpper(operand.Arena.SymbolValue(root.Symbol()))
		arg := operand.Subexpression(operand.Arena.ArgumentAt(int(root.Left)))
		switch name {
		case "STRLENS", "STRLENSU", "STRFORM", "TOSTR":
			return formattedWrapperCompletes(arg)
		case "ABS":
			inner, ok := arg.Node()
			if !ok || inner.Kind != model.ExprCall {
				return false
			}
			name := strings.ToUpper(arg.Arena.SymbolValue(inner.Symbol()))
			return (name == "STRLENS" || name == "STRLENSU") && formattedWrapperCompletes(arg)
		}
	}
	return false
}
