package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"slices"
	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type functionReturnPlanBuilder struct {
	plan                flowcall.FunctionReturnPlan
	function            flowir.Function
	engine              string
	expression          bool
	last                string
	parameterCandidate  bool
	pureCandidate       bool
	literalGateEligible bool
	literalGateSeen     bool
	namePolicy          pkpolicy.NamePolicy
}

func NewFunctionReturnPlanBuilder(function flowir.Function, engine string, policies ...pkpolicy.NamePolicy) functionReturnPlanBuilder {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return functionReturnPlanBuilder{
		plan:     flowcall.FunctionReturnPlan{Engine: engine, NamePolicy: policy},
		function: function, engine: engine,
		namePolicy:         policy,
		parameterCandidate: function.Expression,
		pureCandidate:      true,
		literalGateEligible: function.Expression && !function.StringReturn &&
			function.Definite && !function.Ambiguous && !function.Duplicate &&
			len(function.ParamNames) == 0,
	}
}

func (b *functionReturnPlanBuilder) Consume(line flowir.Statement) {
	statement := line.Statement()
	if statement.Kind == model.StatementDirective && statement.Command == flowir.FunctionReturnDirective {
		b.plan.ReturnDirective = statement.Text
	}
	b.ConsumeLiteralGate(line, statement)
	calls := line.MetadataEvaluatedCallNames()
	liveCalls, deadCalls, parsedCalls := SummaryStatementCallPaths(line)
	activeCalls := b.ConsumeCalls(calls, liveCalls, deadCalls, parsedCalls)
	b.ConsumeStatement(statement, activeCalls != 0)
	if statement.Command != "RETURNF" {
		return
	}
	b.ConsumeReturn(line)
}

func (b *functionReturnPlanBuilder) ConsumeLiteralGate(line flowir.Statement, statement flowir.SyntaxStatement) {
	if !b.literalGateEligible || statement.Kind == model.StatementEmpty {
		return
	}
	if statement.Kind == model.StatementDirective {
		if statement.Command == flowir.FunctionReturnDirective {
			b.plan.LiteralGateDirective = statement.Text
		}
		return
	}
	if statement.Kind != model.StatementCommand || statement.Command != "RETURNF" || b.literalGateSeen {
		b.literalGateEligible = false
		return
	}
	operand := line.CachedExpression()
	if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
		b.literalGateEligible = false
		return
	}
	node := operand.Arena.NodeAt(operand.Expression)
	if node.Kind != model.ExprInteger || node.Integer() < 0 || node.Integer() > 1 {
		b.literalGateEligible = false
		return
	}
	b.literalGateSeen = true
}

func (b *functionReturnPlanBuilder) ConsumeCalls(calls []string, live, dead map[string]bool, parsed bool) int {
	active := 0
	for _, callee := range calls {
		var ok bool
		callee = flowir.FunctionReferenceName(b.namePolicy, callee)
		ok = callee != ""
		if !ok {
			continue
		}
		deadOnly := parsed && dead[callee] && !live[callee]
		if !deadOnly {
			active++
		}
		spec, builtin := flowir.LookupBuiltinSpec(callee)
		if builtin && spec.Kind&contracts.BuiltinMethod != 0 {
			b.plan.DirectUnsafe = b.plan.DirectUnsafe || !flowir.BuiltinSemanticsAvailableForKind(spec, b.engine, contracts.BuiltinMethod)
			continue
		}
		b.plan.AllCalls = append(b.plan.AllCalls, callee)
		if !deadOnly {
			b.plan.ExecutionCalls = append(b.plan.ExecutionCalls, callee)
		}
	}
	return active
}

func (b *functionReturnPlanBuilder) ConsumeStatement(statement flowir.SyntaxStatement, hasCalls bool) {
	if statement.Command == flowir.FunctionReturnDirective || statement.Command == "#FUNCTIONS" {
		b.expression = true
	}
	if b.expression && statement.Kind == model.StatementCommand {
		b.last = statement.Command
		if flowir.ReturnSummaryControlFlow(statement.Command) {
			b.plan.LiteralInvalid = true
		}
	}
	empty := statement.Kind == model.StatementEmpty || statement.Kind == model.StatementDirective || statement.Kind == model.StatementLabel
	if statement.Command != "RETURNF" && ((!empty && !parameterSummaryStructure(statement.Command)) || hasCalls) {
		b.parameterCandidate, b.pureCandidate = false, false
	}
}

func (b *functionReturnPlanBuilder) ConsumeReturn(line flowir.Statement) {
	operand := line.CachedExpression()
	if !operand.Parsed {
		if b.expression {
			b.plan.LiteralInvalid = true
		}
		b.parameterCandidate = false
		return
	}
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	if b.expression {
		b.plan.LiteralReturns = append(b.plan.LiteralReturns, ref)
	}
	if b.parameterCandidate {
		b.plan.ParameterReturns = append(b.plan.ParameterReturns, ref)
	}
	if b.pureCandidate {
		b.plan.Calls = abstractExpressionCallsIDLive(ref.Arena, ref.ID, b.plan.Calls, b.namePolicy)
	}
}

func abstractExpressionCallsIDLive(arena *flowir.Arena, id model.ExprID, calls []string, policies ...pkpolicy.NamePolicy) []string {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if arena == nil || !arena.Contains(id) {
		return calls
	}
	var visit func(model.ExprID, bool)
	visit = func(current model.ExprID, dead bool) {
		if !arena.Contains(current) {
			return
		}
		node := arena.NodeAt(current)
		if node.Kind == model.ExprCall && !dead {
			if name, ok := policy.Normalize(pkpolicy.NameFunctions, arena.SymbolValue(node.Symbol())); ok {
				calls = append(calls, name)
			}
		}
		switch node.Kind {
		case model.ExprUnary:
			visit(node.Left, dead)
		case model.ExprBinary:
			visit(node.Left, dead)
			value, known := EvalConstConditionID(arena, node.Left, nil)
			_, skipped := AbstractShortCircuitValue(flowvalue.Constant(value), arena.SymbolValue(node.Symbol()))
			switch {
			case known && skipped:
				visit(node.Right, true)
			default:
				visit(node.Right, dead)
			}
		case model.ExprConditional:
			visit(node.Left, dead)
			value, known := EvalConstConditionID(arena, node.Left, nil)
			switch {
			case !known:
				visit(node.Right, dead)
				visit(node.Third, dead)
			case value != 0:
				visit(node.Right, dead)
				visit(node.Third, true)
			default:
				visit(node.Right, true)
				visit(node.Third, dead)
			}
		case model.ExprCall, model.ExprArray:
			start := 0
			if node.Kind == model.ExprCall && summaryMetadataSelectorIgnored(flowir.OperandIR{Arena: arena, Expression: current, Parsed: true}, node) {
				start = 1
			}
			for index := start; index < int(node.Count); index++ {
				visit(arena.ArgumentAt(int(node.Left)+index), dead)
			}
		}
	}
	visit(id, false)
	return calls
}

func parameterSummaryStructure(command string) bool {
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "SIF":
		return true
	}
	return false
}

func (b *functionReturnPlanBuilder) Finish() flowcall.FunctionReturnPlan {
	b.plan.BindingCalls = b.plan.AllCalls
	if b.expression && b.last != "RETURNF" {
		b.plan.LiteralInvalid = true
	}
	f := b.function
	if b.parameterCandidate && f.Expression && f.Definite && !f.Ambiguous && !f.Duplicate {
		b.plan.ParameterShape = true
	}
	b.plan.PureShape = b.pureCandidate
	if !b.literalGateEligible || !b.literalGateSeen {
		b.plan.LiteralGateDirective = ""
	}
	return b.plan
}

func ReturnFormalDependenciesWithRefs(ref flowir.ExprRef, params []string, refs []bool, policies ...pkpolicy.NamePolicy) []uint64 {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if ref.Arena == nil || ref.ID == 0 || len(params) == 0 {
		return nil
	}
	index := make(map[string]int, len(params))
	arrayIndex := make(map[string]int, len(params))
	for i, param := range params {
		base := flowir.StateName(policy, pkpolicy.NameVariables, param)
		index[base] = i
		if separator := strings.IndexByte(base, ':'); separator >= 0 {
			base = base[:separator]
		}
		arrayIndex[base] = i
	}
	bits := make([]uint64, (len(params)+63)/64)
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if !ref.Arena.Contains(id) {
			return
		}
		node := ref.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprName:
			name := flowir.StateName(policy, pkpolicy.NameVariables, ref.Arena.SymbolValue(node.Symbol()))
			i, ok := index[name]
			if !ok {
				i, ok = index[flowir.FormalTargetForName(name, policy)]
			}
			if ok {
				bits[i/64] |= uint64(1) << (i % 64)
			}
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		case model.ExprArray:
			base := flowir.StateName(policy, pkpolicy.NameVariables, ref.Arena.SymbolValue(node.Symbol()))
			var suffix strings.Builder
			valid := true
			for i := range int(node.Count) {
				value, ok := flowir.EvalConstID(ref.Arena, ref.Arena.ArgumentAt(int(node.Left)+i), nil)
				if !ok {
					valid = false
					break
				}
				suffix.WriteByte(':')
				suffix.WriteString(strconv.Itoa(value))
			}
			if valid {
				if i, ok := index[base+suffix.String()]; ok {
					bits[i/64] |= uint64(1) << (i % 64)
				} else if i, ok := arrayIndex[base]; ok {
					bits[i/64] |= uint64(1) << (i % 64)
				}
			} else if i, ok := arrayIndex[base]; ok && i < len(refs) && refs[i] {
				bits[i/64] |= uint64(1) << (i % 64)
			}
			for i := range int(node.Count) {
				visit(ref.Arena.ArgumentAt(int(node.Left) + i))
			}
		case model.ExprCall:
			for i := range int(node.Count) {
				visit(ref.Arena.ArgumentAt(int(node.Left) + i))
			}
		}
	}
	visit(ref.ID)
	for len(bits) > 0 && bits[len(bits)-1] == 0 {
		bits = bits[:len(bits)-1]
	}
	return bits
}

func ReturnGlobalDependencies(
	ref flowir.ExprRef,
	params []string,
	globals map[string]flowir.GlobalDecl,
	policies ...pkpolicy.NamePolicy,
) []string {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if ref.Arena == nil || ref.ID == 0 {
		return nil
	}
	formals := make(map[string]bool, len(params))
	for _, param := range params {
		formals[flowir.StateName(policy, pkpolicy.NameVariables, param)] = true
	}
	set := map[string]bool{}
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if !ref.Arena.Contains(id) {
			return
		}
		node := ref.Arena.NodeAt(id)
		switch node.Kind {
		case model.ExprName:
			name := flowir.StateName(policy, pkpolicy.NameVariables, ref.Arena.SymbolValue(node.Symbol()))
			global, ok := globals[name]
			if !formals[name] && ok && global.Known && global.Count == 1 {
				set[name] = true
			}
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		case model.ExprCall:
			for i := range int(node.Count) {
				visit(ref.Arena.ArgumentAt(int(node.Left) + i))
			}
		}
	}
	visit(ref.ID)
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func ReturnGlobalElementDependencies(
	ref flowir.ExprRef,
	params []string,
	globals map[string]flowir.GlobalDecl,
	policies ...pkpolicy.NamePolicy,
) []string {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if ref.Arena == nil || ref.ID == 0 {
		return nil
	}
	formals := make(map[string]bool, len(params))
	for _, param := range params {
		formals[flowir.StateName(policy, pkpolicy.NameVariables, param)] = true
	}
	set := map[string]bool{}
	flowir.VisitExpressionArrays(ref.Arena, ref.ID, func(node model.ExprNode) {
		returnGlobalElementDependency(set, formals, globals, ref.Arena, node, policy)
	})
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func returnGlobalElementDependency(set map[string]bool, formals map[string]bool, globals map[string]flowir.GlobalDecl, arena *flowir.Arena, node model.ExprNode, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
	global, ok := globals[name]
	if formals[name] || !ok || !global.Known || global.Count != 1 || node.Count == 0 {
		return
	}
	suffix, ok := constantArraySuffix(arena, node)
	if ok {
		set["$ARRAY:"+name+suffix] = true
	}
}

func constantArraySuffix(arena *flowir.Arena, node model.ExprNode) (string, bool) {
	var suffix strings.Builder
	for i := range int(node.Count) {
		value := EvalAbstractID(arena, arena.ArgumentAt(int(node.Left)+i), nil)
		if !value.IsConstant() {
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value.Min))
	}
	return suffix.String(), true
}
