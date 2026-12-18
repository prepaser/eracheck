package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func abstractConditionCommand(command string) bool {
	op := contracts.ExecutionFor(command).Operation
	return op == contracts.OpCondition || op == contracts.OpWhile
}

func caseCanMatchInterval(clauses []flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	if len(clauses) == 0 || !selected.Known() {
		return false, false
	}
	if len(clauses) == 1 && clauses[0].Comparison {
		return comparisonCanMatchInterval(clauses[0], selected)
	}
	if ranges, ok := flowcfg.LiteralCaseRanges(clauses); ok {
		return rangesCanMatchInterval(ranges, selected)
	}
	return scalarClausesCanMatchInterval(clauses, selected)
}

func rangesCanMatchInterval(ranges []flowcfg.CaseRange, selected flowvalue.Value) (bool, bool) {
	for _, r := range ranges {
		if r.Min <= r.Max && selected.Min <= r.Max && r.Min <= selected.Max {
			return true, true
		}
	}
	return false, true
}

func scalarClausesCanMatchInterval(clauses []flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	for _, clause := range clauses {
		if len(clause.Values) != 1 {
			return false, false
		}
		n, ok := flowir.EvalOperandConst(clause.Values[0], nil)
		if !ok {
			return false, false
		}
		if selected.Min <= n && n <= selected.Max {
			return true, true
		}
	}
	return false, true
}

func comparisonCanMatchInterval(clause flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	if len(clause.Values) != 1 {
		return false, false
	}
	n, ok := flowir.EvalOperandConst(clause.Values[0], nil)
	if !ok {
		return false, false
	}
	switch clause.Operator {
	case "=", "==":
		return selected.Min <= n && n <= selected.Max, true
	case "!=":
		return !selected.IsConstant() || selected.Min != n, true
	case "<":
		return selected.Min < n, true
	case "<=":
		return selected.Min <= n, true
	case ">":
		return selected.Max > n, true
	case ">=":
		return selected.Max >= n, true
	}
	return false, false
}

func sifUnreachable(nodes []flowcfg.Node, at int) bool {
	return at > 0 && nodes[at-1].Command() == "SIF" && nodes[at-1].ConstKnown && nodes[at-1].Constant == 0
}

type abstractCheckContext struct {
	result                *WorkResult
	nodes                 []flowcfg.Node
	edges                 []flowgraph.EdgeSet
	states                flowcfg.States
	effects               map[string]flowcall.Summary
	invocations           map[flowir.Location][]flowcall.SummaryInvocation
	namedArrays           map[string][]int
	suppressed            map[int]bool
	runtimeProof          *flowcertificate.SourceAuthorities
	initial               flowvalue.Env
	functionName          string
	namePolicy            pkpolicy.NamePolicy
	verifyReachable       func(int) bool
	loadTimeReduction     bool
	available             map[string]bool
	closedProfile         bool
	skipDisplay           []flowcfg.SkipDisplayState
	uncertainInputGuard   []bool
	authority             *runtimeFactLineageVerifier
	dataTableOptionsCache *dataTableOptionsVerifierCache
	caseOwners            []int
	compoundTargetReads   map[int]bool
	outcomes              *executionOutcomes
	reportedOrderedArrays map[model.StatementID]bool
}

type sequentialDiagnosticState struct {
	flowstate.Reader
	editor              flowstate.Editor
	base                flowstate.Reader
	policy              pkpolicy.NamePolicy
	mutated             bool
	revision            uint64
	unsafeRevision      uint64
	unsafeArena         *flowir.Arena
	unsafeCalls         map[model.ExprID]bool
	memo                *floweval.AbstractEvaluationMemo
	invalidExpr         bool
	repeatReset         bool
	bitFaultIndex       int
	characterCount      *characterCountProof
	characterAggregates map[string]characterAggregateProof
	formattedCompleted  map[formattedOperandCompletionKey]struct{}
}

func (s *sequentialDiagnosticState) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	s.writable().SetFact(key, value)
	s.changed()
}

func (s *sequentialDiagnosticState) DeleteFact(key flowstate.FactKey) {
	s.writable().DeleteFact(key)
	s.changed()
}

func (s *sequentialDiagnosticState) InvalidateFactFamily(family flowstate.FactFamily) {
	s.writable().InvalidateFactFamily(family)
	s.changed()
}

func (s *sequentialDiagnosticState) InvalidateFactPrefix(prefix string) {
	s.writable().InvalidateFactPrefix(prefix)
	s.changed()
}

func (s *sequentialDiagnosticState) ClearMutableFacts() {
	s.writable().ClearMutableFacts()
	s.changed()
}

func (s *sequentialDiagnosticState) changed() {
	s.revision++
	clear(s.formattedCompleted)
	if s.memo != nil {
		clear(s.memo.Access)
		clear(s.memo.Risk)
	}
}

func (s *sequentialDiagnosticState) IdentifierPolicy() pkpolicy.NamePolicy {
	return s.policy
}

func (s *sequentialDiagnosticState) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	if source, ok := s.base.(flowcertificate.SyntaxPolicyReader); ok {
		return source.SyntaxPolicy()
	}
	return pkpolicy.SyntaxPolicy{}, false
}

func (s *sequentialDiagnosticState) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthority(s.base, name)
}

func (s *sequentialDiagnosticState) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthorityEntry(s.base, name)
}

func (s *sequentialDiagnosticState) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return flowcall.LookupBranchReturnAuthority(s.base, name)
}

func (s *sequentialDiagnosticState) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return flowcertificate.LookupExistCSVAuthority(s.base)
}

func (s *sequentialDiagnosticState) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return flowcertificate.LookupERDAuthority(s.base, variable, dimension, explicit)
}

func cloneSequentialDiagnosticState(reader flowstate.Reader) *sequentialDiagnosticState {
	state := &sequentialDiagnosticState{Reader: reader, base: reader, policy: flowstate.ReaderIdentifierPolicy(reader)}
	if previous, ok := reader.(*sequentialDiagnosticState); ok {
		state.Reader = previous.Reader
		if previous.editor != nil {
			state.Reader = materializeSequentialDiagnosticState(previous.Reader)
		}
	}
	return state
}

func (s *sequentialDiagnosticState) writable() flowstate.Editor {
	if s.editor == nil {
		s.editor = copySequentialDiagnosticState(s.Reader)
		s.Reader = s.editor
	}
	return s.editor
}

func copySequentialDiagnosticState(reader flowstate.Reader) flowstate.Editor {
	if state, ok := reader.(flowstate.State); ok {
		return state.CloneAbstractState()
	}
	return materializeSequentialDiagnosticState(reader)
}

func materializeSequentialDiagnosticState(reader flowstate.Reader) flowstate.Editor {
	values := flowvalue.Env{}
	reader.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		values[fact.Name] = value
		return true
	})
	return floweval.MapStateView{
		Values: values, NamePolicy: flowstate.ReaderIdentifierPolicy(reader),
	}
}

func sequentialDiagnosticMutation(state *sequentialDiagnosticState) bool {
	return state != nil && state.mutated
}

func prepareRepeatDiagnosticState(node flowcfg.Node, state *sequentialDiagnosticState) {
	if node.Command() != "REPEAT" || state == nil {
		return
	}
	floweval.InvalidateCountReferenceAliases(state)
	flowstate.SetAbstractWriteFact(state, "COUNT", flowvalue.Constant(0))
	state.repeatReset = true
}

func applySequentialDiagnosticExpression(
	arena *flowir.Arena,
	id model.ExprID,
	state *sequentialDiagnosticState,
	memo **floweval.AbstractEvaluationMemo,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
) flowvalue.Value {
	if state == nil || state.invalidExpr || arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	if n := arena.NodeAt(id); n.Kind == model.ExprInteger || n.Kind == model.ExprString && !n.FormattedDynamic() {
		return floweval.EvalAbstractReaderID(arena, id, state)
	}
	if !state.mutated {
		if state.unsafeArena != arena || state.unsafeRevision != state.revision {
			state.unsafeArena, state.unsafeRevision = arena, state.revision
			clear(state.unsafeCalls)
		}
		if state.unsafeCalls == nil {
			state.unsafeCalls = make(map[model.ExprID]bool)
		}
		state.mutated = floweval.ExpressionHasUnsafeCallMemo(arena, id, state, state.unsafeCalls)
	}
	if *memo == nil || (*memo).Arena != arena {
		*memo = &floweval.AbstractEvaluationMemo{
			Arena: arena, Values: make(map[model.ExprID]flowvalue.Value),
			Access: make(map[floweval.ExpressionAccessKey]floweval.ExpressionAccess),
			Risk:   make(map[model.ExprID]floweval.DivisionRiskResult),
		}
	}
	state.memo = *memo
	return floweval.EvalAbstractStateID(arena, id, floweval.Context{
		Reader: state, Editor: state, RuntimeProof: runtimeProof,
		Statement: statement, Memo: *memo, DiagnosticSequential: true,
	})
}

func verifiedNodeReachable(verify func(int) bool, at int) bool {
	return verify == nil || verify(at)
}
