package eval

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func formattedPotentialMutation(arena *flowir.Arena, node model.ExprNode, depth int) bool {
	if !node.FormattedDynamic() {
		return false
	}
	if depth >= 32 || arena == nil || node.FormattedSource() == 0 {
		return true
	}
	body := model.ParseFormattedBody(arena.SymbolValue(node.FormattedSource()), model.NamePolicy{})
	if !body.Complete {
		return true
	}
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	for _, part := range body.Parts {
		if part.Width != "" {
			return true
		}
		for _, source := range []string{part.Value, part.Width} {
			if source == "" {
				continue
			}
			expression := flowir.NewOperandIRIn(scratch, source)
			if !expression.Parsed || formattedSubexpressionMutation(scratch, expression.Expression, depth+1) {
				return true
			}
		}
	}
	return false
}

func formattedSubexpressionMutation(arena *flowir.Arena, root model.ExprID, depth int) bool {
	if depth >= 32 {
		return true
	}
	pending := []model.ExprID{root}
	for visited := 0; len(pending) != 0; visited++ {
		if visited >= 1<<16 {
			return true
		}
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if !arena.Contains(id) {
			return true
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprString:
			if formattedPotentialMutation(arena, node, depth+1) {
				return true
			}
		case model.ExprCall:
			return true
		case model.ExprUnary:
			if IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
				return true
			}
			pending = append(pending, node.Left)
		case model.ExprBinary:
			pending = append(pending, node.Left, node.Right)
		case model.ExprConditional:
			pending = append(pending, node.Left, node.Right, node.Third)
		case model.ExprArray:
			args := arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return true
			}
			pending = append(pending, args...)
		case model.ExprInteger, model.ExprName:
		default:
			return true
		}
	}
	return false
}

func evalFormattedStringState(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if state.Editor != nil {
		if node.FormattedSource() == 0 {
			state.Editor.ClearMutableFacts()
		} else {
			applyRuntimeFormattedBodyWithContext(arena.SymbolValue(node.FormattedSource()), state.Editor, state.StringArray, nil, 0)
		}
	}
	return flowvalue.Unknown()
}

func SimpleFormattedIncrement(arena *flowir.Arena, id model.ExprID) (string, bool) {
	if arena == nil || !arena.Contains(id) {
		return "", false
	}
	node := arena.NodeAt(id)
	if !node.FormattedDynamic() || node.FormattedSource() == 0 {
		return "", false
	}
	source := strings.TrimSpace(arena.SymbolValue(node.FormattedSource()))
	body := model.ParseFormattedBody(source, model.NamePolicy{})
	if !body.Complete || body.Triple || len(body.Parts) != 1 || !body.Parts[0].Numeric || body.Parts[0].Width != "" ||
		len(source) < 2 || source[0] != '{' || source[len(source)-1] != '}' || strings.TrimSpace(source[1:len(source)-1]) != body.Parts[0].Value {
		return "", false
	}
	return body.Parts[0].Value, true
}

func HandleFormattedIncrementAssignment(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities) bool {
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return false
	}
	call, ok := assignment.Value.Node()
	if !ok {
		return false
	}
	skipped := false
	if call.Kind == model.ExprBinary {
		left := assignment.Value.Arena.NodeAt(call.Left)
		op := assignment.Value.Arena.SymbolValue(call.Symbol())
		if left.Kind != model.ExprInteger || !(op == "&&" && left.Integer() == 0 || op == "||" && left.Integer() == 1) {
			return false
		}
		call = assignment.Value.Arena.NodeAt(call.Right)
		skipped = true
	}
	if call.Kind != model.ExprCall {
		return false
	}
	if runtime == nil ||
		runtime.CfgAuthority == nil || !runtime.CfgAuthority.Valid() || runtime.FunctionShadowAuthority == nil ||
		!runtime.FunctionShadowAuthority.ValidFor(runtime.NamePolicy) || runtime.CfgAuthority.Profile() != runtime.Profile ||
		runtime.CfgAuthority.PolicyRevision() != runtime.NamePolicy.Revision() || !runtime.CfgAuthority.SyntaxMatches(runtime.SyntaxPolicy) ||
		!engine.ProofFunctionShadowCompatible(graph.CFGCertificate{Authority: runtime.CfgAuthority, NamePolicy: runtime.NamePolicy}, runtime.FunctionShadowAuthority) {
		return false
	}
	if _, hasRef := state.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
		return false
	}
	left, ok := assignment.Target.Node()
	if !ok || left.Kind != model.ExprName {
		return false
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	destination := flowcertificate.ScopedVariableName(state, policy, assignment.Target.Arena.SymbolValue(left.Symbol()))
	if destination == "" || strings.ContainsAny(destination, ":@$") {
		return false
	}
	if _, system := contracts.SystemVariable(destination); system {
		return false
	}
	name := flowir.FunctionReferenceName(policy, assignment.Value.Arena.SymbolValue(call.Symbol()))
	if flowcertificate.AbstractBuiltinShadowed(state, name) || !BuiltinAvailableInState(name, state) || runtime.FunctionShadowAuthority.Shadows(name, runtime.NamePolicy) {
		return false
	}
	index := 0
	switch {
	case name == "STRLENS" && call.Count == 1:
	case name == "REGEXPMATCH" && call.Count == 2:
		first := assignment.Value.Arena.NodeAt(assignment.Value.Arena.ArgumentAt(int(call.Left)))
		if first.Kind != model.ExprString || first.Formatted() {
			return false
		}
		index = 1
	default:
		return false
	}
	fragment, ok := SimpleFormattedIncrement(assignment.Value.Arena, assignment.Value.Arena.ArgumentAt(int(call.Left)+index))
	if !ok {
		return false
	}
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.NamePolicy = policy
	operand := flowir.NewOperandIRIn(scratch, fragment)
	if !operand.Parsed {
		return false
	}
	node := scratch.NodeAt(operand.Expression)
	if node.Kind != model.ExprUnary || !IsIncrementOperator(scratch.SymbolValue(node.Symbol())) {
		return false
	}
	target := scratch.NodeAt(node.Left)
	if target.Kind != model.ExprName {
		return false
	}
	targetName := flowcertificate.ScopedVariableName(state, policy, scratch.SymbolValue(target.Symbol()))
	if targetName == "" || strings.ContainsAny(targetName, ":@$") || targetName == destination {
		return false
	}
	if _, system := contracts.SystemVariable(targetName); system {
		return false
	}
	if !skipped {
		evalAbstractMutableIDWithRuntime(scratch, operand.Expression, state, runtime, model.StatementID(ir.Index()))
	}
	flowstate.DeleteAbstractWriteFact(state, destination)
	return true
}

func StatementHasFormattedMutation(ir flowir.Statement) bool {
	st := ir.Statement()
	if flowir.RawFormStringCommand(st.Command) {
		body := model.ParseFormattedBody(st.Text, model.NamePolicy{})
		if !body.Complete {
			return true
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		for _, part := range body.Parts {
			for _, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				op := flowir.NewOperandIRIn(arena, source)
				if !op.Parsed || formattedSubexpressionMutation(arena, op.Expression, 0) {
					return true
				}
			}
		}
	}
	visit := func(op flowir.OperandIR) bool {
		return op.Parsed && expressionHasFormattedMutation(op.Arena, op.Expression)
	}
	if assignment, ok := ir.CachedAssignment(); ok && (visit(assignment.Target) || visit(assignment.Value)) {
		return true
	}
	if visit(ir.CachedExpression()) {
		return true
	}
	if st.Command == "CASE" {
		for _, clause := range ir.CachedCaseClauses() {
			if slices.ContainsFunc(clause.Values, visit) {
				return true
			}
		}
	}
	if operands, parsed := ir.CachedEvaluatedOperands(); parsed {
		found := false
		operands.Each(func(op flowir.OperandIR) bool {
			found = visit(op)
			return !found
		})
		if found {
			return true
		}
	}
	found := false
	ir.CachedOperands().Each(func(op flowir.OperandIR) bool {
		found = visit(op)
		return !found
	})
	return found
}

func expressionHasFormattedMutation(arena *flowir.Arena, root model.ExprID) bool {
	if arena == nil {
		return false
	}
	pending := []model.ExprID{root}
	for visited := 0; len(pending) != 0; visited++ {
		if visited >= 1<<16 {
			return true
		}
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if !arena.Contains(id) {
			return true
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprString:
			if formattedPotentialMutation(arena, node, 0) {
				return true
			}
		case model.ExprUnary:
			pending = append(pending, node.Left)
		case model.ExprBinary:
			pending = append(pending, node.Left, node.Right)
		case model.ExprConditional:
			pending = append(pending, node.Left, node.Right, node.Third)
		case model.ExprArray, model.ExprCall:
			args := arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return true
			}
			pending = append(pending, args...)
		}
	}
	return false
}
