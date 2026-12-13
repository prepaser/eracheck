package eval

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func HandleOutputCall(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities) bool {
	operand := ir.CachedExpression()
	assignment, assigned := ir.CachedAssignment()
	if assigned {
		operand = assignment.Value
	}
	if !operand.Parsed && !assigned && flowir.PrintStringExpressionCommand(ir.Statement().Command) {
		text := ir.Statement().Operands
		head, _, call := strings.Cut(text, "(")
		policy := flowstate.ReaderIdentifierPolicy(state)
		if call && flowir.FunctionReferenceName(policy, strings.TrimSpace(head)) == "REPLACE" {
			scratch := flowir.AcquireExpressionScratch()
			defer flowir.ReleaseExpressionScratch(scratch)
			scratch.NamePolicy = policy
			operand = flowir.NewOperandIRIn(scratch, text)
		}
	}
	if !operand.Parsed && assigned && runtime != nil {
		scratch := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(scratch)
		scratch.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
		policy := runtime.CertificateSyntaxPolicy().Effective()
		syntax := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive}
		parsed := flowir.NewExecutionOperandIRIn(scratch, operand.Source(), syntax)
		node, ok := parsed.Node()
		if !ok || node.Kind != model.ExprCall || flowir.FunctionReferenceName(scratch.ArenaPolicy(), scratch.SymbolValue(node.Symbol())) != "DT_SELECT" || node.Count != 4 || scratch.ArgumentAt(int(node.Left)) == 0 || scratch.ArgumentAt(int(node.Left)+3) == 0 {
			return false
		}
		operand = parsed
	}

	node, ok := operand.Node()
	if !ok {
		return false
	}
	if node.Kind == model.ExprBinary {
		op := operand.Arena.SymbolValue(node.Symbol())
		left := operand.Arena.NodeAt(node.Left)
		if left.Kind != model.ExprInteger || !((op == "&&" && left.Integer() == 0) || (op == "||" && left.Integer() != 0)) {
			return false
		}
		operand = operand.Subexpression(node.Right)
		node, ok = operand.Node()
		if !ok || node.Kind != model.ExprCall || !outputCallWithoutArgumentEffects(operand, state) {
			return false
		}
		return true
	}
	if node.Kind != model.ExprCall {
		return false
	}
	name := flowir.FunctionReferenceName(operand.Arena.ArenaPolicy(), operand.Arena.SymbolValue(node.Symbol()))
	if flowcertificate.AbstractBuiltinShadowed(state, name) || !BuiltinAvailableInState(name, state) {
		return false
	}
	args := make([]flowir.OperandIR, 0, int(node.Count))
	for i := range int(node.Count) {
		id := operand.Arena.ArgumentAt(int(node.Left) + i)
		if id == 0 {
			args = append(args, flowir.OperandIR{})
			continue
		}
		if len(AbstractExpressionCallsID(operand.Arena, id, nil)) != 0 || !assigned && ExpressionHasStateMutation(operand.Arena, id) {
			return false
		}
		args = append(args, operand.Subexpression(id))
	}
	if !assigned && name == "REPLACE" && len(args) == 4 {
		values := [4]flowvalue.Value{}
		for i, arg := range args {
			if arg.Parsed {
				values[i] = EvalAbstractReaderID(arg.Arena, arg.Expression, state)
			}
		}
		if definitelyInvalidBuiltinCall(name, values[:], state) {
			state.ClearMutableFacts()
			return true
		}
	}
	return ApplyOutputBuiltinEffectsWithProof(name, args, state, runtime, model.StatementID(ir.Index()))
}

func outputCallWithoutArgumentEffects(operand flowir.OperandIR, state flowstate.Reader) bool {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprCall {
		return false
	}
	name := flowir.FunctionReferenceName(operand.Arena.ArenaPolicy(), operand.Arena.SymbolValue(node.Symbol()))
	if !(strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMVAR") || strings.HasPrefix(name, "ENUMMACRO") || name == "REGEXPMATCH" || name == "DT_SELECT" || name == "DT_COLUMN_NAMES" || name == "ENUMFILES") || flowcertificate.AbstractBuiltinShadowed(state, name) || !BuiltinAvailableInState(name, state) {
		return false
	}
	for i := range int(node.Count) {
		id := operand.Arena.ArgumentAt(int(node.Left) + i)
		if id != 0 && (ExpressionHasStateMutation(operand.Arena, id) || expressionMayContainDivision(operand.Arena, id) || len(AbstractExpressionCallsID(operand.Arena, id, nil)) != 0) {
			return false
		}
	}
	return true
}
