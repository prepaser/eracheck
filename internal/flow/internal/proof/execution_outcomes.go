package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

// Each analysis owns its statement occurrences. Only detached evidence may
// survive releasing the propagation state that established a cut.
type executionOutcomes struct {
	graphics pklineage.GraphicsExits
	nodes    []flowcfg.Node
	failures map[int]verifiedFailure
	cuts     []int
	checked  []statementChecks
}

type verifiedFailure struct {
	execution.Outcome
	statement model.StatementID
	evidence  failureEvidence
}

type failureEvidence interface {
	verifiedExecutionFailure()
}

func (*assertionProof) verifiedExecutionFailure()        {}
func (*powerOverflowProof) verifiedExecutionFailure()    {}
func (numericFailureProof) verifiedExecutionFailure()    {}
func (verifiedTerminalCall) verifiedExecutionFailure()   {}
func (firstControlZeroProof) verifiedExecutionFailure()  {}
func (firstWhileOrderedProof) verifiedExecutionFailure() {}
func (domainOutcome) verifiedExecutionFailure()          {}
func (constructionZeroProof) verifiedExecutionFailure()  {}
func (*assignmentOutcome) verifiedExecutionFailure()     {}

func (out *executionOutcomes) statement(at int) model.StatementID {
	if at >= 0 && at < len(out.nodes) {
		return out.nodes[at].Plan().ID
	}
	return 0
}

func (out *executionOutcomes) at(at int) verifiedFailure {
	if out != nil {
		if saved, ok := out.failures[at]; ok && saved.statement == out.statement(at) {
			return saved
		}
	}
	return verifiedFailure{}
}

func retainFailure(out *executionOutcomes, at int, outcome execution.Outcome, evidence failureEvidence) execution.Outcome {
	if out == nil || !outcome.Stops() {
		return outcome
	}
	if out.failures == nil {
		out.failures = make(map[int]verifiedFailure)
	}
	if prior := out.at(at); prior.Stops() && !outcome.Precedes(prior.Outcome) {
		if prior.Precedes(outcome) || !outcome.Failed() || prior.Outcome == outcome && sameFailureSite(prior.evidence, evidence) {
			return prior.Outcome
		}
		// Both proofs establish termination, but neither establishes a unique first cause.
		if prior.Reached != outcome.Reached {
			outcome.Reached = 0
		}
		evidence = nonUniqueFailure
	}
	out.failures[at] = verifiedFailure{Outcome: outcome, statement: out.statement(at), evidence: evidence}
	return outcome
}

func sameFailureSite(a, b failureEvidence) bool {
	switch x := a.(type) {
	case cvarsetFailure:
		y, ok := b.(cvarsetFailure)
		return ok && x == y
	case statementFailure:
		y, ok := b.(statementFailure)
		return ok && x == y
	case operandFailure:
		y, ok := b.(operandFailure)
		return ok && x == y
	case domainOutcome:
		y, ok := b.(domainOutcome)
		return ok && x.failure == y.failure && x.name == y.name && x.arena == y.arena && x.operand == y.operand && x.message == y.message
	}
	return false
}

func evidenceAt[T failureEvidence](out *executionOutcomes, at int) (T, bool) {
	evidence, ok := out.at(at).evidence.(T)
	return evidence, ok
}

func (out *executionOutcomes) recordDomain(at int, p domainOutcome) execution.Outcome {
	if !p.Stops() {
		return p.Outcome
	}
	// A domain check can delegate an individual operand to the ordinary walker.
	if _, saved := evidenceAt[operandFailure](out, at); saved {
		return out.at(at).Outcome
	}
	return retainFailure(out, at, p.Outcome, p)
}

// A negative search result is reusable only while the site's inputs are unchanged.
type statementChecks uint8

const (
	checkedNumeric statementChecks = 1 << iota
	checkedAssignment
	readsAssignmentTarget
	checkedFirstControl
	checkedFirstWhile
)

func (out *executionOutcomes) mark(at int, check statementChecks) {
	if out == nil || len(out.nodes) == 0 {
		return
	}
	if out.checked == nil {
		out.checked = make([]statementChecks, len(out.nodes))
	}
	out.checked[at] |= check
}

func (out *executionOutcomes) has(at int, check statementChecks) bool {
	return out != nil && at >= 0 && at < len(out.checked) && out.checked[at]&check != 0
}

// A terminal edge may be removed only by the failure selected for this
// occurrence. Ordinary transfers (return, jump) do not enter this path.
func (out *executionOutcomes) cut(at int, outcome execution.Outcome, edges []flowgraph.EdgeSet) bool {
	if !outcome.Failed() || edges[at].Len() == 0 {
		return false
	}
	selected := out.at(at)
	if !selected.Failed() || selected.Outcome != outcome {
		return false
	}
	out.cuts = append(out.cuts, at)
	edges[at].Clear()
	return true
}

// These checks publish through the semantic or guarded-argument pass. They
// carry no references to the current propagation state.
type statementFailure uint8

const (
	rejectedConstruction statementFailure = iota + 1
	rejectedCall
	invalidTarget
	invalidArgument
	failedOutput
	failedControl
	nonUniqueFailure
)

func (statementFailure) verifiedExecutionFailure() {}

func (c abstractCheckContext) rejectBeforeOperands(at int, phase execution.Phase, reason statementFailure) execution.Outcome {
	return retainFailure(c.outcomes, at, execution.Rejection(phase), reason)
}

func (c abstractCheckContext) rejected(at int, phase execution.Phase, step int, reason statementFailure) execution.Outcome {
	return retainFailure(c.outcomes, at, execution.Failure(phase, step), reason)
}

func (c abstractCheckContext) runtimeCheck(at int, failed bool, reason statementFailure) execution.Outcome {
	if !failed {
		return execution.Outcome{}
	}
	if selected := c.outcomes.at(at); selected.Stops() {
		return selected.Outcome
	}
	return c.rejected(at, execution.Runtime, 0, reason)
}

type operandFailure struct {
	source     string
	expression model.ExprID
}

func (operandFailure) verifiedExecutionFailure() {}
func (f operandFailure) matches(operand flowir.OperandIR) bool {
	return operand.Parsed && f.expression == operand.Expression && f.source == operand.Source()
}

func (c abstractCheckContext) failedOperand(at, step int, operand flowir.OperandIR) execution.Outcome {
	if selected := c.outcomes.at(at); selected.Stops() {
		return selected.Outcome
	}
	return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, step), operandFailure{source: operand.Source(), expression: operand.Expression})
}

type arrayCommandFailure struct {
	guard   model.ArgumentGuard
	message string
}

func (arrayCommandFailure) verifiedExecutionFailure() {}

func (out *executionOutcomes) graphicsExits() pklineage.GraphicsExits {
	if out == nil {
		return pklineage.GraphicsExits{}
	}
	return out.graphics
}
