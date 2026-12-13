package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func booleanConstraintValueID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Value {
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind != model.ExprBinary || op != "&&" && op != "||" {
		return flowvalue.Unknown()
	}
	if abstractConstraintComplexityID(arena, id, 16) > 16 {
		return flowvalue.Unknown()
	}
	return booleanConstraintEnvironmentValueID(arena, id, constraintEnvironmentID(arena, id, values))
}

func booleanConstraintReaderValueID(arena *flowir.Arena, id model.ExprID, reader flowstate.Reader) flowvalue.Value {
	if reader == nil || arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	node := arena.NodeAt(id)
	op := arena.SymbolValue(node.Symbol())
	if node.Kind != model.ExprBinary || op != "&&" && op != "||" ||
		abstractConstraintComplexityID(arena, id, 16) > 16 || constraintNeedsParentID(arena, id) {
		return flowvalue.Unknown()
	}
	collector := constraintKeyCollector{arena: arena, reader: reader}
	collector.Collect(id)
	if collector.count == 0 {
		return flowvalue.Unknown()
	}
	env := make(flowvalue.Env, collector.count)
	for _, name := range collector.keys[:collector.count] {
		if value, found := reader.LookupFact(flowstate.NewFactKey(name)); found {
			env[name] = value
		} else {
			env[name] = flowvalue.Interval(flowir.IntMin(), flowir.IntMax())
		}
	}
	return booleanConstraintEnvironmentValueID(arena, id, env)
}

func booleanConstraintEnvironmentValueID(arena *flowir.Arena, id model.ExprID, env flowvalue.Env) flowvalue.Value {
	if len(env) == 0 {
		return flowvalue.Unknown()
	}
	_, trueOK := RefineConditionID(env, arena, id, true)
	_, falseOK := RefineConditionID(env, arena, id, false)
	if !trueOK {
		return flowvalue.Constant(0)
	}
	if !falseOK {
		return flowvalue.Constant(1)
	}
	return flowvalue.Unknown()
}

func abstractConstraintComplexityID(arena *flowir.Arena, id model.ExprID, limit int) int {
	count := 0
	var visit func(model.ExprID)
	visit = func(id model.ExprID) {
		if count > limit || !arena.Contains(id) {
			return
		}
		count++
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprUnary:
			visit(node.Left)
		case model.ExprBinary:
			visit(node.Left)
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			visit(node.Right)
			visit(node.Third)
		case model.ExprCall, model.ExprArray:
			for i := range int(node.Count) {
				visit(arena.ArgumentAt(int(node.Left) + i))
			}
		}
	}
	visit(id)
	return count
}

func constraintEnvironmentID(arena *flowir.Arena, id model.ExprID, values flowvalue.Env) flowvalue.Env {
	collector := constraintKeyCollector{arena: arena, values: values}
	collector.Collect(id)
	if collector.count == 0 {
		return nil
	}
	env := make(flowvalue.Env, collector.count+1)
	for _, name := range collector.keys[:collector.count] {
		if value, ok := flowvalue.AbstractLookup(values, name); ok {
			env[name] = value
		} else {
			env[name] = flowvalue.Interval(flowir.IntMin(), flowir.IntMax())
		}
	}
	addConstraintParent(env, arena, id, values)
	return env
}

type constraintKeyCollector struct {
	arena  *flowir.Arena
	values flowvalue.Env
	reader flowstate.Reader
	keys   [16]string
	count  int
}

func (c *constraintKeyCollector) Add(name string) {
	if name == "" || c.Contains(name) || c.count == len(c.keys) {
		return
	}
	c.keys[c.count], c.count = name, c.count+1
}

func (c *constraintKeyCollector) Contains(name string) bool {
	for _, existing := range c.keys[:c.count] {
		if existing == name {
			return true
		}
	}
	return false
}

func (c *constraintKeyCollector) Collect(id model.ExprID) {
	if !c.arena.Contains(id) {
		return
	}
	node := c.arena.NodeAt(id)
	if node.Kind == model.ExprUnary && c.arena.SymbolValue(node.Symbol()) == "!" {
		c.Collect(node.Left)
		return
	}
	if node.Kind != model.ExprBinary {
		return
	}
	op := c.arena.SymbolValue(node.Symbol())
	if op == "&&" || op == "||" {
		c.Collect(node.Left)
		c.Collect(node.Right)
		return
	}
	if !constraintComparisonOperator(op) {
		return
	}
	c.AddExpr(node.Left)
	c.AddExpr(node.Right)
}

func (c *constraintKeyCollector) AddExpr(id model.ExprID) {
	if c.reader != nil {
		node := c.arena.NodeAt(id)
		switch node.Kind {
		case model.ExprName:
			c.Add(flowcertificate.ScopedVariableName(c.reader, c.arena.ArenaPolicy(), c.arena.SymbolValue(node.Symbol())))
		case model.ExprArray:
			if name, ok := AbstractArrayKeyReaderID(c.arena, node, c.reader); ok {
				c.Add(name)
			}
		}
		return
	}
	if name, ok := abstractExprKeyID(c.arena, id, c.values); ok {
		c.Add(name)
	}
}

func constraintComparisonOperator(op string) bool {
	switch op {
	case "==", "!=", "<>", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func addConstraintParent(env flowvalue.Env, arena *flowir.Arena, id model.ExprID, values flowvalue.Env) {
	if len(values) == 0 || !constraintNeedsParentID(arena, id) {
		return
	}
	holder, ok := values[flowvalue.AbstractFactsKey]
	if !ok {
		holder.Min = 1
	}
	metadata := &flowvalue.AbstractValueMetadata{Parent: values}
	if holder.Metadata != nil {
		metadata.Facts = holder.Metadata.Facts
		metadata.Shared = holder.Metadata.Shared
		metadata.Referenced = holder.Metadata.Referenced
	}
	holder.Metadata = metadata
	env[flowvalue.AbstractFactsKey] = holder
}

func constraintNeedsParentID(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		return flowir.Key(arena.SymbolValue(node.Symbol())) == "__FUNCTION__"
	case model.ExprCall:
		return true
	case model.ExprUnary:
		return constraintNeedsParentID(arena, node.Left)
	case model.ExprBinary:
		return constraintNeedsParentID(arena, node.Left) ||
			constraintNeedsParentID(arena, node.Right)
	case model.ExprConditional:
		return constraintNeedsParentID(arena, node.Left) ||
			constraintNeedsParentID(arena, node.Right) ||
			constraintNeedsParentID(arena, node.Third)
	case model.ExprArray:
		for i := range int(node.Count) {
			if constraintNeedsParentID(arena, arena.ArgumentAt(int(node.Left)+i)) {
				return true
			}
		}
	}
	return false
}

func abstractConstraintComplexity(x flowir.Expr, limit int) int {
	arena, id := flowir.CompactExpression(x)
	return abstractConstraintComplexityID(arena, id, limit)
}

type OverlayStateReader struct {
	Parent flowstate.Reader           `json:"-"`
	Values map[string]flowvalue.Value `json:"-"`
}

func (r OverlayStateReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	bundle, present := r.LookupSummaryEntry(name)
	if !present || bundle.Capability == nil || !bundle.Capability.ValidForRevision(bundle.Revision) {
		return pksummary.SummaryCallCapability{}, false
	}
	return bundle, true
}

func (r OverlayStateReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthorityEntry(r.Parent, name)
}

func (r OverlayStateReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return flowcall.LookupBranchReturnAuthority(r.Parent, name)
}

func (r OverlayStateReader) LookupFact(fact flowstate.FactKey) (flowvalue.Value, bool) {
	if value, ok := r.Values[fact.Name]; ok {
		return value, true
	}
	return r.Parent.LookupFact(fact)
}

func (r OverlayStateReader) RangeFacts(yield func(flowstate.FactKey, flowvalue.Value) bool) {
	for name, value := range r.Values {
		if !yield(flowstate.NewFactKey(name), value) {
			return
		}
	}
	r.Parent.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		if _, shadowed := r.Values[fact.Name]; shadowed {
			return true
		}
		return yield(fact, value)
	})
}

func evalAbstractCallStateIR(call abstractCallIR, state Context) flowvalue.Value {
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	conditional := conditionalBuiltinCall(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name)
	if state.mutationOnly {
		arguments := call.args
		conditionalEvaluated := false
		if call.arena != nil && call.arena.Contains(call.id) {
			if conditional {
				arguments = evaluateMutableConditionalCallArguments(call, state)
				conditionalEvaluated = true
			} else if guardedExpressionArgumentPlan(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
				arguments = evaluateMutableGuardedArguments(call, state)
				conditionalEvaluated = true
			} else {
				arguments = RuntimeEvaluatedCallArguments(call.arena, call.arena.NodeAt(call.id), state.Reader)
			}
		}
		if !conditionalEvaluated {
			for _, argument := range arguments {
				EvalAbstractStateID(call.arena, argument, state)
			}
			if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
				return flowvalue.Unknown()
			}
			if state.Editor != nil && name == "HTML_STRINGLINES" && htmlStringLinesRepeatsWidth(call.arena, call.args, state.Reader) {
				state.Editor.ClearMutableFacts()
			}
		}
		if state.Editor != nil && call.arena != nil {
			applyOutputBuiltinEffects(name, guardedCallOperands(call.arena, call.args), state.Editor, true, outputBuiltinEffectProof(name, state))
		}
		readOnly := state
		readOnly.Editor = nil
		readOnly.mutationOnly = false
		if !conditionalEvaluated {
			readOnly.Memo = nil
		}
		return evalAbstractCallStateIR(call, readOnly)
	}
	if state.Editor != nil && call.arena != nil && call.arena.Contains(call.id) {
		arguments := abstractCallEvaluatedArguments(call, state)
		mutates := false
		for _, argument := range call.args {
			mutates = mutates || ExpressionHasStateMutation(call.arena, argument) ||
				conditional && ExpressionHasUnsafeCall(call.arena, argument, state.Reader)
		}
		if mutates {
			// Call arguments are evaluated before the callee. Evaluate every
			// reached argument in native order so earlier reads see the state
			// that existed before a later increment. The expression memo keeps
			// the call evaluator from evaluating them a second time.
			state = prepareAbstractEvaluation(call.arena, call.id, state)
			if state.Memo == nil {
				state.Memo = &AbstractEvaluationMemo{
					Arena: call.arena, Values: make(map[model.ExprID]flowvalue.Value),
					Access: make(map[ExpressionAccessKey]ExpressionAccess),
					Risk:   make(map[model.ExprID]DivisionRiskResult),
				}
			}
			if conditional {
				arguments = evaluateMutableConditionalCallArguments(call, state)
			} else if guardedExpressionArgumentPlan(name) && BuiltinAvailableInState(name, state.Reader) && !flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
				arguments = evaluateMutableGuardedArguments(call, state)
			} else {
				for _, argument := range arguments {
					EvalAbstractStateID(call.arena, argument, state)
				}
			}
			if state.completion != nil && *state.completion == pkexpr.CompletionFailed {
				return flowvalue.Unknown()
			}
			reached := make(map[model.ExprID]bool, len(arguments))
			for _, argument := range arguments {
				reached[argument] = true
			}
			for _, argument := range call.args {
				if !reached[argument] {
					state.Memo.Values[argument] = flowvalue.Unknown()
				}
			}
			if name == "HTML_STRINGLINES" && htmlStringLinesRepeatsWidth(call.arena, call.args, state.Reader) {
				state.Editor.ClearMutableFacts()
			}
		}
	}
	if state.Editor != nil && call.arena != nil {
		applyOutputBuiltinEffects(name, guardedCallOperands(call.arena, call.args), state.Editor, true, outputBuiltinEffectProof(name, state))
	}
	if state.Editor != nil && state.DiagnosticSequential && name == "VARSETEX" {
		return applyDiagnosticNamedVariableSetter(call, state)
	}
	if name == "" {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if value, ok := evalCertifiedBranchReturn(call, state, name); ok {
		return value
	}
	if value, ok := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractFunctionPrefix + name)); ok {
		return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, flowvalue.AbstractFunctionPrefix+name)
	}
	if summary, ok := state.Reader.LookupFact(flowstate.NewFactKey("$SUMMARY:" + name)); ok {
		if value, ok := evalAbstractCallSummary(call, state, name, summary); ok {
			return value
		}
	}
	if flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		if !state.inFormattedBody {
			invalidateUnknownCallState(state)
		}
		return flowvalue.Unknown()
	}
	if LegacyWinAPIGraphicsGuard(name, state.Reader) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if value, _ := state.Reader.LookupFact(flowstate.NewFactKey("$DISABLED:" + name)); value.IsConstant() {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if spec, ok := flowir.BuiltinSpecForPolicy(state.Policy(), call.name); !ok || spec.Kind&contracts.BuiltinMethod == 0 {
		if !state.inFormattedBody {
			invalidateUnknownCallState(state)
		}
		return flowvalue.Unknown()
	}
	if !BuiltinAvailableInState(name, state.Reader) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if name == "HTML_STRINGLINES" && htmlStringLinesEmptyText(call.arena, call.args, state.Reader) {
		return flowvalue.Constant(0)
	}
	if builtinPreconditionRelevant(name) {
		preconditionArgs := make([]flowvalue.Value, len(call.args))
		for index := range call.args {
			preconditionArgs[index] = call.ArgumentState(index, state)
		}
		matrix := builtinMatrixValidity(call, state)
		if builtinMatrixResultNeedsProof(name, preconditionArgs, state.Reader) {
			index := builtinMatrixArgumentIndex(name, len(preconditionArgs))
			if matrix == nil {
				return flowvalue.Unknown()
			}
			if _, known := matrix(index); !known {
				return flowvalue.Unknown()
			}
		}
		if definitelyInvalidBuiltinCallWithMatrix(name, preconditionArgs, state.Reader, matrix, flowcertificate.AbstractFontSize(state.Reader)) {
			return flowvalue.Unknown()
		}
	}
	if abstractUnsupportedBuiltinMethod(name) {
		invalidateUnknownCallState(state)
		return flowvalue.Unknown()
	}
	if name == "CURRENTALIGN" && len(call.args) == 0 {
		return abstractCurrentAlignment(state.Reader)
	}
	if name == "REPLACE" {
		args, valid := abstractCallArguments(call, state)
		if valid {
			if value, exact := abstractReplaceLiteral(args); exact {
				return value
			}
		}
	}
	if name == "EXISTCSV" {
		if value, ok := evalAbstractExistCSV(call, state); ok {
			return value
		}
	}
	if value, ok := evalAbstractCallContext(name, call, state); ok {
		return value
	}
	if value, ok := evalAbstractNamedVariableRead(call, state, name); ok {
		return value
	}
	if value, ok := evalAbstractERDCall(call, state, name); ok {
		return value
	}
	if result, ok := transferResourceCallState(call, state); ok {
		return result
	}
	if result, ok := exactMethodResultForState(name, len(call.args), state.Reader); ok {
		return result
	}
	if aggregate, ok := evalAbstractAggregateBuiltin(call, state); ok {
		return aggregate
	}
	return evalAbstractBuiltinCall(call, state, name)
}

func conditionalBuiltinCall(name string) bool {
	return name == "ALLSAMES" || name == "ENCODETOUNI"
}

func evaluateMutableConditionalCallArguments(call abstractCallIR, state Context) []model.ExprID {
	if len(call.args) == 0 {
		return nil
	}
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	reached := make([]model.ExprID, 0, len(call.args))
	evaluate := func(id model.ExprID) flowvalue.Value {
		reached = append(reached, id)
		return EvalAbstractStateID(call.arena, id, state)
	}
	switch name {
	case "ENCODETOUNI":
		first := evaluate(call.args[0])
		if len(call.args) == 1 || first.Kind == flowvalue.StringValue && first.Text == "" {
			return reached
		}
		if first.Kind != flowvalue.StringValue {
			invalidateUnknownCallState(state)
			return reached
		}
		evaluate(call.args[1])
		return reached
	case "ALLSAMES":
		first := evaluate(call.args[0])
		if len(call.args) == 1 {
			return reached
		}
		second := evaluate(call.args[1])
		equal, known := conditionalArgumentEquality(first, second)
		if !known {
			invalidateUnknownCallState(state)
			return reached
		}
		if !equal {
			return reached
		}
		for _, id := range call.args[2:] {
			value := evaluate(id)
			equal, known = conditionalArgumentEquality(first, value)
			if !known {
				invalidateUnknownCallState(state)
				return reached
			}
			if !equal {
				return reached
			}
		}
	}
	return reached
}

func conditionalArgumentEquality(left, right flowvalue.Value) (bool, bool) {
	value := EvalAbstractBinary("==", left, right)
	if !value.IsConstant() {
		return false, false
	}
	return value.Min != 0, true
}

func invalidateUnknownCallState(state Context) {
	if state.Editor != nil {
		state.Editor.ClearMutableFacts()
	}
}

func abstractCallEvaluatedArguments(call abstractCallIR, state Context) []model.ExprID {
	if call.arena == nil || !call.arena.Contains(call.id) {
		return nil
	}
	node := call.arena.NodeAt(call.id)
	arguments := RuntimeEvaluatedCallArguments(call.arena, node, state.Reader)
	name := flowir.FunctionReferenceName(state.Policy(), call.name)
	if flowcertificate.AbstractBuiltinShadowed(state.Reader, name) {
		return arguments
	}
	if name == "HTML_STRINGLINES" {
		arguments = HtmlStringLinesEvaluatedArgs(call.arena, arguments, state.Reader)
	}
	spec, hasSpec := flowir.BuiltinSpecForPolicy(state.Policy(), name)
	if hasSpec && spec.HasEagerPrefix {
		if GuardedArgumentPlan(name) {
			return guardedCallArguments(call.arena, call.id, name, arguments, state)
		}
		gate := state
		gate.Editor = nil
		gate.Memo = nil
		count := DivisionRiskEagerArgumentCount(call.arena, arguments, name, spec.EagerArguments, gate)
		orderedPrefix := false
		if divisionRiskXMLCall(name) || name == "XML_SET" || name == "XML_SET_BYNAME" {
			arguments = DivisionRiskResourceEvaluationOrder(name, arguments)
			orderedPrefix = true
		}
		arguments = arguments[:min(count, len(arguments))]
		if !orderedPrefix {
			arguments = DivisionRiskResourceEvaluationOrder(name, arguments)
		}
		return arguments
	}
	return DivisionRiskResourceEvaluationOrder(name, arguments)
}

func evalAbstractExistCSV(call abstractCallIR, state Context) (flowvalue.Value, bool) {
	if len(call.args) < 1 || len(call.args) > 2 || call.arena == nil {
		return flowvalue.Value{}, false
	}
	capability, present := ReaderExistCSV(state.Reader)
	if !present {
		return flowvalue.Value{}, false
	}
	for _, id := range call.args {
		if !call.arena.Contains(id) || call.arena.NodeAt(id).Kind != model.ExprInteger {
			return flowvalue.Value{}, false
		}
	}
	profile := pkvalue.EngineCommon
	if value, _ := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmueraEMProfileFact)); value.IsConstant() && value.Min == 1 {
		profile = pkvalue.EngineEmueraEM
	} else if value, _ := state.Reader.LookupFact(flowstate.NewFactKey(flowvalue.AbstractEmuera1824ProfileFact)); value.IsConstant() && value.Min == 1 {
		profile = pkvalue.EngineEmuera1824
	}
	first := call.arena.NodeAt(call.args[0]).Integer()
	isSP := len(call.args) == 2 && call.arena.NodeAt(call.args[1]).Integer() != 0
	value, ok := capability.Query(profile, int64(first), isSP)
	if !ok {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(flowcertificate.AbstractValueFromKernel(value), flowvalue.AbstractCallProof, flowvalue.AbstractExistCSVDependency), true
}

func evalAbstractNamedVariableRead(call abstractCallIR, state Context, name string) (flowvalue.Value, bool) {
	if name != "GETVAR" && name != "GETVARS" || state.RuntimeProof == nil || state.Statement == 0 || len(call.args) != 1 {
		return flowvalue.Value{}, false
	}
	target := flowir.ExpressionSourceID(call.arena, call.args[0])
	if target == "" {
		return flowvalue.Value{}, false
	}
	actual, fact, ok := NamedVariableReadTarget(target, state.Policy(), state.RuntimeProof.SyntaxPolicy)
	if !ok {
		return flowvalue.Value{}, false
	}
	verification := pklineage.VerifyNamedVariableRead(pklineage.NamedVariableReadClaim{
		Source: flowir.ExpressionSourceID(call.arena, call.id), Target: flowcertificate.RuntimeMutationTarget(actual),
		Declarations: state.RuntimeProof.Evidence.Declarations(model.RuntimeEffect{Statement: state.Statement, Target: actual}),
		NamePolicy:   state.Policy(), SyntaxPolicy: state.RuntimeProof.SyntaxPolicy,
	})
	if !verification.Certified {
		return flowvalue.Value{}, false
	}
	value, found := state.Reader.LookupFact(flowstate.NewFactKey(fact))
	if !found || !value.Tracked() || verification.String != (value.Kind == flowvalue.StringValue) {
		return flowvalue.Value{}, false
	}
	return flowvalue.WithAbstractDependency(value, flowvalue.AbstractCallProof, fact, value.Dependencies), true
}

func NamedVariableReadTarget(source string, policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) (model.ActualOperand, string, bool) {
	if len(source) < 2 || source[0] != '"' || source[len(source)-1] != '"' {
		return model.ActualOperand{}, "", false
	}
	value := model.DecodeStringLiteral(source[1 : len(source)-1])
	target, ok := pklineage.CanonicalNamedVariableTargetWithSyntax(value, policy, syntax)
	if !ok {
		return model.ActualOperand{}, "", false
	}
	name, suffix, element := strings.Cut(target, ":")
	if name == "" {
		return model.ActualOperand{}, "", false
	}
	if !element {
		return model.ActualOperand{Kind: model.ActualName, Name: name, Exact: true}, name, true
	}
	if suffix == "" {
		return model.ActualOperand{}, "", false
	}
	actual := model.ActualOperand{Kind: model.ActualElement, Name: name, Suffix: ":" + suffix, Exact: true}
	return actual, flowvalue.AbstractArrayPrefix + name + actual.Suffix, true
}
