package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Context struct {
	Reader               flowstate.Reader                   `json:"-"`
	Editor               flowstate.Editor                   `json:"-"`
	Values               flowvalue.Env                      `json:"-"`
	MapMode              bool                               `json:"-"`
	RuntimeProof         *flowcertificate.SourceAuthorities `json:"-"`
	Statement            model.StatementID                  `json:"-"`
	NamePolicy           pkpolicy.NamePolicy                `json:"-"`
	mutationOnly         bool
	DiagnosticSequential bool              `json:"-"`
	StringArray          func(string) bool `json:"-"`
	formattedCall        *FormattedCallContext
	inFormattedBody      bool
	Started              bool                    `json:"-"`
	Memo                 *AbstractEvaluationMemo `json:"-"`
	ReplayBudget         *AbstractReplayBudget   `json:"-"`
	branchBudget         *int
	completion           *pkexpr.Completion
}

func (s Context) Policy() pkpolicy.NamePolicy {
	if s.NamePolicy.Configured || s.NamePolicy.Variables != pkpolicy.NameMatchUnknown || s.NamePolicy.Functions != pkpolicy.NameMatchUnknown || s.NamePolicy.Labels != pkpolicy.NameMatchUnknown {
		return s.NamePolicy
	}
	if reader, ok := s.Reader.(interface{ IdentifierPolicy() pkpolicy.NamePolicy }); ok {
		return reader.IdentifierPolicy()
	}
	return s.NamePolicy
}

func EvalAbstractStateID(
	arena *flowir.Arena,
	id model.ExprID,
	state Context,
) flowvalue.Value {
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	if state.Memo != nil && state.Memo.Arena == arena {
		if value, found := state.Memo.Values[id]; found {
			return value
		}
	}
	// A read-only evaluation still has to observe earlier writes in this expression.
	if !state.Started && state.Editor == nil && state.Reader != nil && expressionHasStateMutationMemo(arena, id, state.Memo) {
		memo := state.Memo
		state = cloneEvaluationState(state)
		state.Memo = memo
	}
	state = prepareAbstractEvaluation(arena, id, state)
	value := evalAbstractNodeID(arena, id, state)
	if state.Memo != nil && state.Memo.Arena == arena {
		state.Memo.Values[id] = value
	}
	return value
}

func evalAbstractNodeID(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return flowvalue.Constant(node.Integer())
	case model.ExprString:
		if node.FormattedDynamic() {
			return evalFormattedStringState(arena, node, state)
		}
		return flowvalue.StringConstant(arena.SymbolValue(node.Symbol()))
	case model.ExprName:
		return evalAbstractName(arena, node, state)
	case model.ExprArray:
		return evalAbstractArray(arena, node, state)
	case model.ExprUnary:
		return evalAbstractUnary(arena, node, state)
	case model.ExprBinary:
		return evalAbstractBinaryStateID(arena, id, node, state)
	case model.ExprConditional:
		return evalAbstractConditional(arena, node, state)
	case model.ExprCall:
		call := abstractCallIR{arena: arena, id: id, name: arena.SymbolValue(node.Symbol()), args: arena.ArgSpan(node.Left, node.Count)}
		value := evalAbstractCallStateIR(call, state)
		if state.inFormattedBody && state.Editor != nil {
			return applyFormattedUserCall(call, state, value)
		}
		return value
	}
	return flowvalue.Unknown()
}

func evalAbstractName(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	name := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(node.Symbol()))
	if name == "__LINE__" && state.RuntimeProof != nil && state.RuntimeProof.SyntaxPolicy.Configured && state.Statement != 0 {
		statement := state.RuntimeProof.Reader.StatementRef(state.Statement)
		if statement != nil && statement.Location.Line > 0 {
			line := 0
			if state.RuntimeProof.SyntaxPolicy.Debug {
				line = int(statement.Location.Line)
			}
			return flowvalue.Constant(line)
		}
	}
	if _, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, name); declared {
		return flowvalue.Unknown()
	}
	if target, character, known := flowstate.CharacterScalarTarget(state.Reader, name); character {
		if !known || characterSlotUnavailable(state.Reader, target) {
			return flowvalue.Unknown()
		}
		value, _ := state.Reader.LookupFact(flowstate.NewFactKey(target))
		return value
	}
	if value, _ := flowstate.LookupAbstractWriteFact(state.Reader, name); value.Tracked() {
		return value
	}
	if name == "__FUNCTION__" {
		value, _ := state.Reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION_VARIABLE"))
		return value
	}
	return flowvalue.Unknown()
}

func evalAbstractArray(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if name, ok := state.Policy().Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol())); ok && name == "RAND" && node.Count == 1 {
		bound := arena.NodeAt(arena.ArgumentAt(int(node.Left)))
		if bound.Kind == model.ExprInteger && bound.Integer() > 0 {
			return flowvalue.Interval(0, bound.Integer()-1)
		}
	}
	name, ok := abstractArrayKeyStateID(arena, node, state)
	if !ok {
		return flowvalue.Unknown()
	}
	if characterSlotUnavailable(state.Reader, name) {
		return flowvalue.Unknown()
	}
	value, _ := flowstate.LookupAbstractWriteFact(state.Reader, name)
	return value
}

func evalAbstractUnary(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		return evalAbstractIncrement(arena, node, state)
	}
	if arena.SymbolValue(node.Symbol()) == "-" && state.Reader != nil &&
		ExpressionHasUnsafeCall(arena, node.Left, state.Reader) &&
		!ExpressionHasStateMutation(arena, node.Left) {
		EvalAbstractStateID(arena, node.Left, state)
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	value := EvalAbstractStateID(arena, node.Left, state)
	if arena.SymbolValue(node.Symbol()) == "-" && ExpressionHasStateMutation(arena, node.Left) {
		// The native unary-minus operator reads its operand twice. Keep the
		// first read for the MIN_VALUE check and execute the second read after
		// its side effects.
		second := evalAbstractStateIDUncached(arena, node.Left, state)
		if !value.Known() {
			return flowvalue.Unknown()
		}
		value = second
	}
	if !value.Known() {
		return flowvalue.Unknown()
	}
	switch arena.SymbolValue(node.Symbol()) {
	case "+":
		return value
	case "-":
		if value.Min == flowir.IntMin() {
			if value.IsConstant() {
				if n, ok := pkvalue.WrappedIntBinary("-", 0, value.Min); ok {
					return flowvalue.WithAbstractDependency(flowvalue.Constant(n), value.Proof, value.Dependencies)
				}
			}
			return flowvalue.Unknown()
		}
		return flowvalue.WithAbstractDependency(flowvalue.Interval(-value.Max, -value.Min), value.Proof, value.Dependencies)
	case "!":
		return evalAbstractNot(value)
	case "~":
		return flowvalue.WithAbstractDependency(flowvalue.Interval(^value.Max, ^value.Min), value.Proof, value.Dependencies)
	}
	return flowvalue.Unknown()
}

func evalAbstractStateIDUncached(arena *flowir.Arena, id model.ExprID, state Context) flowvalue.Value {
	if state.ReplayBudget != nil {
		if state.ReplayBudget.Remaining == 0 {
			invalidateUnknownCallState(state)
			return flowvalue.Unknown()
		}
		state.ReplayBudget.Remaining--
	}
	memo := state.Memo
	state.Memo = nil
	value := EvalAbstractStateID(arena, id, state)
	state.Memo = memo
	return value
}

func IsIncrementOperator(op string) bool {
	switch op {
	case "++", "--", "++post", "--post":
		return true
	default:
		return false
	}
}

func incrementOperatorDelta(op string) (int, bool) {
	switch op {
	case "++", "++post":
		return 1, true
	case "--", "--post":
		return -1, true
	default:
		return 0, false
	}
}

func evalAbstractIncrement(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	if state.Reader == nil || arena == nil || !arena.Contains(node.Left) {
		return flowvalue.Unknown()
	}
	delta, ok := incrementOperatorDelta(arena.SymbolValue(node.Symbol()))
	if !ok {
		return flowvalue.Unknown()
	}
	target := flowir.OperandIR{Arena: arena, Expression: node.Left, Parsed: true}
	targetNode := arena.NodeAt(node.Left)
	name := ""
	switch targetNode.Kind {
	case model.ExprName:
		name = flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(targetNode.Symbol()))
		if _, declared := flowstate.DeclaredCharacterArrayRank(state.Reader, name); declared {
			if state.Editor != nil {
				clearAbstractVariableState(state.Editor, name)
			}
			return flowvalue.Unknown()
		}
	case model.ExprArray:
		var keyOK bool
		name, keyOK = AbstractArrayNaturalKeyStateID(arena, targetNode, state)
		if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
			return flowvalue.Unknown()
		}
		if !keyOK {
			if state.Editor != nil {
				InvalidateReferenceWriteAliases(target, state.Editor)
				flowstate.InvalidateAbstractArrayFacts(state.Editor, flowvalue.AbstractArrayPrefix+flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(targetNode.Symbol()))+":")
			}
			return flowvalue.Unknown()
		}
	default:
		return flowvalue.Unknown()
	}
	if name == "" {
		return flowvalue.Unknown()
	}
	current, found := flowstate.LookupAbstractWriteFact(state.Reader, name)
	if !found || !current.Known() || current.Kind != flowvalue.IntervalValue {
		if state.Editor != nil {
			InvalidateReferenceWriteAliases(target, state.Editor)
			deleteCharacterWriteFacts(target, state.Editor, name)
		}
		return flowvalue.Unknown()
	}
	low, lowOK := flowir.AddChecked(current.Min, delta)
	high, highOK := flowir.AddChecked(current.Max, delta)
	if !lowOK || !highOK {
		if state.Editor != nil {
			InvalidateReferenceWriteAliases(target, state.Editor)
			deleteCharacterWriteFacts(target, state.Editor, name)
		}
		return flowvalue.Unknown()
	}
	next := flowvalue.WithAbstractDependency(flowvalue.Interval(low, high), flowvalue.AbstractSymbolProof, name, current.Dependencies)
	if state.Editor != nil {
		InvalidateReferenceWriteAliases(target, state.Editor, next)
		flowstate.SetAbstractWriteFact(state.Editor, name, next)
		syncCharacterAliasWrite(target, state.Editor, name, next, current.Dependencies)
	}
	if strings.HasSuffix(arena.SymbolValue(node.Symbol()), "post") {
		return current
	}
	return next
}

func evalAbstractNot(value flowvalue.Value) flowvalue.Value {
	if value.Min == 0 && value.Max == 0 {
		return flowvalue.WithAbstractDependency(flowvalue.Constant(1), value.Proof, value.Dependencies)
	}
	if value.Max < 0 || value.Min > 0 {
		return flowvalue.WithAbstractDependency(flowvalue.Constant(0), value.Proof, value.Dependencies)
	}
	return flowvalue.Unknown()
}

func evalAbstractBinaryStateID(
	arena *flowir.Arena,
	id model.ExprID,
	node model.ExprNode,
	state Context,
) flowvalue.Value {
	op := arena.SymbolValue(node.Symbol())
	if value, ok := impossibleBuiltinStringComparisonStateID(arena, node, state.Reader); ok {
		return value
	}
	plan := contracts.BinaryFor(op)
	var left, right flowvalue.Value
	if plan.DivisorFirst {
		// Emuera evaluates the divisor before the dividend and raises a zero
		// divisor before evaluating the left operand.
		right = EvalAbstractStateID(arena, node.Right, state)
		if right.IsConstant() && right.Min == 0 {
			if state.completion != nil {
				*state.completion = pkexpr.CompletionFailed
			}
			return flowvalue.Unknown()
		}
		left = EvalAbstractStateID(arena, node.Left, state)
	} else {
		left = EvalAbstractStateID(arena, node.Left, state)
	}
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if value, ok := AbstractShortCircuitValue(left, op); ok {
		return value
	}
	if plan.Lazy &&
		state.Editor != nil && !left.IsConstant() && state.inFormattedBody && ExpressionHasUnsafeCall(arena, node.Right, state.Reader) {
		unchanged, branch := cloneEvaluationState(state), cloneEvaluationState(state)
		branch.completion = nil
		EvalAbstractStateID(arena, node.Right, branch)
		joinEvaluationStates(state.Editor, unchanged.Editor, branch.Editor)
		return flowvalue.Unknown()
	}
	if plan.Lazy &&
		state.Editor != nil && !left.IsConstant() && ExpressionHasStateMutation(arena, node.Right) {
		if !invalidateConditionalMutationFacts(arena, node.Right, state) {
			state.Editor.ClearMutableFacts()
		}
		return flowvalue.Unknown()
	}
	if !plan.DivisorFirst {
		if plan.Lazy && !left.IsConstant() {
			state.completion = nil
		}
		right = EvalAbstractStateID(arena, node.Right, state)
	}
	value := EvalAbstractBinary(op, left, right)
	if value.Tracked() {
		return withMergedAbstractDependencies(value, left, right)
	}
	if value, ok := stableScalarIdentity(arena, node, state); ok {
		return value
	}
	if state.MapMode {
		return booleanConstraintValueID(arena, id, state.Values)
	}
	return booleanConstraintReaderValueID(arena, id, state.Reader)
}

func stableScalarIdentity(arena *flowir.Arena, node model.ExprNode, state Context) (flowvalue.Value, bool) {
	if !arena.Contains(node.Left) || !arena.Contains(node.Right) {
		return flowvalue.Value{}, false
	}
	left, right := arena.NodeAt(node.Left), arena.NodeAt(node.Right)
	op := arena.SymbolValue(node.Symbol())
	switch op {
	case "-", "!=", "<", ">", "==", "<=", ">=", "&&", "||", "%", "*":
	default:
		return flowvalue.Value{}, false
	}
	policy := state.Policy()
	numericName := func(n model.ExprNode) bool {
		if n.Kind != model.ExprName || state.RuntimeProof == nil || state.Statement == 0 {
			return false
		}
		raw := arena.SymbolValue(n.Symbol())
		name, ok := policy.Normalize(pkpolicy.NameVariables, raw)
		if !ok || name == "RAND" {
			return false
		}
		owner := state.RuntimeProof.Evidence.Owner(state.Statement)
		if owner == "" {
			return false
		}
		if shape, found := state.RuntimeProof.CertificateVariableShape(owner, name); found {
			return shape.IsNumericScalar()
		}
		spec, found := pkcontracts.SystemVariable(name)
		if !found || spec.Value != pkcontracts.VariableInteger {
			return false
		}
		_, found = state.RuntimeProof.CertificateSystemSlotProof(owner, name, state.Statement)
		return found
	}
	sameName := func(a, b model.ExprNode) bool {
		if a.Kind != model.ExprName || b.Kind != model.ExprName ||
			!policy.Equal(pkpolicy.NameVariables, arena.SymbolValue(a.Symbol()), arena.SymbolValue(b.Symbol())) {
			return false
		}
		return numericName(a)
	}
	switch op {
	case "-", "!=", "<", ">":
		if sameName(left, right) {
			return flowvalue.Constant(0), true
		}
	case "==", "<=", ">=":
		if sameName(left, right) {
			return flowvalue.Constant(1), true
		}
	}
	if op == "&&" || op == "||" {
		if right.Kind == model.ExprUnary && arena.SymbolValue(right.Symbol()) == "!" &&
			arena.Contains(right.Left) && sameName(left, arena.NodeAt(right.Left)) {
			if op == "&&" {
				return flowvalue.Constant(0), true
			}
			return flowvalue.Constant(1), true
		}
	}
	if right.Kind == model.ExprInteger && (op == "%" && right.Integer() == 1 || op == "*" && right.Integer() == 0) && numericName(left) ||
		op == "*" && left.Kind == model.ExprInteger && left.Integer() == 0 && numericName(right) {
		return flowvalue.Constant(0), true
	}
	return flowvalue.Value{}, false
}

// invalidateConditionalMutationFacts preserves facts unrelated to a RHS that
// may be skipped by short-circuit evaluation. Unknown calls and indirect
// targets still require the conservative whole-state invalidation.
func invalidateConditionalMutationFacts(arena *flowir.Arena, id model.ExprID, state Context) bool {
	if arena == nil || !arena.Contains(id) || state.Editor == nil || state.Reader == nil {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		return false
	}
	if node.Kind == model.ExprUnary && IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		target := node.Left
		if !arena.Contains(target) || arena.NodeAt(target).Kind != model.ExprName {
			return false
		}
		name := flowcertificate.ScopedVariableName(state.Reader, state.Policy(), arena.SymbolValue(arena.NodeAt(target).Symbol()))
		if !conditionalMutationSafeScalar(name, state.Policy()) {
			return false
		}
		clearAbstractVariableState(state.Editor, name)
		return true
	}
	switch node.Kind {
	case model.ExprUnary:
		return invalidateConditionalMutationFacts(arena, node.Left, state)
	case model.ExprBinary:
		return invalidateConditionalMutationFacts(arena, node.Left, state) &&
			invalidateConditionalMutationFacts(arena, node.Right, state)
	case model.ExprConditional:
		return invalidateConditionalMutationFacts(arena, node.Left, state) &&
			invalidateConditionalMutationFacts(arena, node.Right, state) &&
			invalidateConditionalMutationFacts(arena, node.Third, state)
	case model.ExprArray:
		for index := range int(node.Count) {
			if !invalidateConditionalMutationFacts(arena, arena.ArgumentAt(int(node.Left)+index), state) {
				return false
			}
		}
	}
	return true
}

func conditionalMutationSafeScalar(name string, policy pkpolicy.NamePolicy) bool {
	if name == "" {
		return false
	}
	base := name
	if index := strings.IndexByte(base, '@'); index >= 0 {
		base = base[:index]
	}
	switch base {
	case "ARG", "ARGS", "ASSI", "ASSIPLAY", "CHARANUM", "COUNT",
		"ISTIMEOUT", "LINECOUNT", "LOCAL", "LOCALS", "MASTER", "PLAYER",
		"RESULT", "RESULTS", "TARGET":
		return false
	}
	_, characterVariable := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy)
	return !characterVariable
}

func AbstractShortCircuitValue(left flowvalue.Value, op string) (flowvalue.Value, bool) {
	value, ok := contracts.BinaryFor(op).ShortCircuit(flowvalue.AbstractTruth(left))
	if !ok {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractSymbolProof, left.Dependencies), true
}

func withMergedAbstractDependencies(value, left, right flowvalue.Value) flowvalue.Value {
	value.Dependencies = flowvalue.MergeDependencies(left.Dependencies, right.Dependencies)
	if value.Dependencies != "" {
		value.Proof = flowvalue.AbstractSymbolProof
	}
	return value
}

func evalAbstractConditional(arena *flowir.Arena, node model.ExprNode, state Context) flowvalue.Value {
	condition := EvalAbstractStateID(arena, node.Left, state)
	if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
		return flowvalue.Unknown()
	}
	if condition.IsConstant() {
		if condition.Min != 0 {
			return EvalAbstractStateID(arena, node.Right, state)
		}
		return EvalAbstractStateID(arena, node.Third, state)
	}
	if state.Editor != nil && (ExpressionHasStateMutation(arena, node.Right) || ExpressionHasStateMutation(arena, node.Third) ||
		state.inFormattedBody && (ExpressionHasUnsafeCall(arena, node.Right, state.Reader) || ExpressionHasUnsafeCall(arena, node.Third, state.Reader))) {
		if state.branchBudget == nil {
			remaining := 32
			state.branchBudget = &remaining
		}
		if *state.branchBudget == 0 {
			state.Editor.ClearMutableFacts()
			return flowvalue.Unknown()
		}
		*state.branchBudget--
		left, right := cloneEvaluationState(state), cloneEvaluationState(state)
		left.completion, right.completion = nil, nil
		leftValue := EvalAbstractStateID(arena, node.Right, left)
		rightValue := EvalAbstractStateID(arena, node.Third, right)
		joinEvaluationStates(state.Editor, left.Editor, right.Editor)
		return flowvalue.JoinValue(leftValue, rightValue)
	}
	state.completion = nil
	return flowvalue.JoinValue(EvalAbstractStateID(arena, node.Right, state), EvalAbstractStateID(arena, node.Third, state))
}

func cloneEvaluationState(state Context) Context {
	var cloned flowstate.State
	if current, ok := state.Reader.(flowstate.State); ok {
		cloned = current.CloneAbstractState()
	} else {
		values := flowvalue.Env{}
		state.Reader.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
			values[key.Name] = value
			return true
		})
		cloned = MapStateView{Values: values, NamePolicy: state.Policy()}
	}
	state.Reader, state.Editor = cloned, cloned
	state.Values, state.MapMode = nil, false
	if view, ok := cloned.(MapStateView); ok {
		state.Values, state.MapMode = view.Values, true
	}
	state.Memo = nil
	return state
}

func joinEvaluationStates(target, left, right flowstate.Editor) {
	joined := left.(flowstate.State).JoinAbstractState(right.(flowstate.State))
	target.ClearMutableFacts()
	joined.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		target.SetFact(key, value)
		return true
	})
}

type abstractCallIR struct {
	arena *flowir.Arena
	id    model.ExprID
	name  string
	args  []model.ExprID
}

func (c abstractCallIR) ArgumentState(index int, state Context) flowvalue.Value {
	if c.arena == nil || index < 0 || index >= len(c.args) {
		return flowvalue.Unknown()
	}
	return EvalAbstractStateID(c.arena, c.args[index], state)
}

func impossibleBuiltinStringComparisonStateID(
	arena *flowir.Arena,
	node model.ExprNode,
	state flowstate.Reader,
) (flowvalue.Value, bool) {
	op := arena.SymbolValue(node.Symbol())
	equal := op == "=="
	if !equal && op != "!=" {
		return flowvalue.Unknown(), false
	}
	left, right := arena.NodeAt(node.Left), arena.NodeAt(node.Right)
	call, literal := left, right
	if call.Kind != model.ExprCall || literal.Kind != model.ExprString {
		call, literal = right, left
	}
	if call.Kind != model.ExprCall || literal.Kind != model.ExprString || call.Count != 0 {
		return flowvalue.Unknown(), false
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	name := flowir.FunctionReferenceName(policy, arena.SymbolValue(call.Symbol()))
	if flowcertificate.AbstractBuiltinShadowed(state, name) {
		return flowvalue.Unknown(), false
	}
	if _, overridden := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); overridden {
		return flowvalue.Unknown(), false
	}
	if _, ok := flowir.BuiltinSpecForPolicy(policy, name); !ok {
		return flowvalue.Unknown(), false
	}
	switch name {
	case "CURRENTALIGN":
		switch arena.SymbolValue(literal.Symbol()) {
		case "LEFT", "CENTER", "RIGHT":
			return flowvalue.Unknown(), false
		default:
			return flowvalue.Constant(flowir.BoolInt(!equal)), true
		}
	}
	return flowvalue.Unknown(), false
}
