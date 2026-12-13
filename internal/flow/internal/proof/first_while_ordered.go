package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type firstWhileOrderedProof struct {
	cfg       graph.CFGCertificate
	at        int
	condition pkexpr.ExprCertificate
	failure   pkexpr.OrderedRuntimeFailure
}

func (p firstWhileOrderedProof) verify(statement uint32) bool {
	return p.failure.Kind != pkexpr.OrderedNoFailure && pklineage.FirstWhileOrderedFailure(p.cfg, p.at, uint64(statement), p.condition) == p.failure
}

func (c abstractCheckContext) firstWhileOrderedFailure(at int, node flowcfg.Node, state flowstate.Reader) *firstWhileOrderedProof {
	if node.Plan().Operation != contracts.OpWhile || c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil || c.authority == nil {
		return nil
	}
	ir := flowcfg.CfgNodeIR(node)
	operand := ir.CachedExpression()
	if !operand.Parsed {
		return nil
	}
	if candidate, _ := arithmeticFaultCandidate(operand); !candidate {
		return nil
	}
	witness := &firstWhileOrderedProof{at: at, cfg: graph.CFGCertificate{Nodes: c.FactLineage().SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: c.runtimeProof.NamePolicy, SyntaxPolicy: c.runtimeProof.SyntaxPolicy,
		Profile: c.runtimeProof.Profile, Authority: c.runtimeProof.CfgAuthority}}
	statement := uint32(ir.Index())
	values, ok := pklineage.FirstWhileEntryFacts(witness.cfg, at, uint64(statement))
	if !ok {
		return nil
	}
	first := cloneSequentialDiagnosticState(detachedProofState(state))
	for name, value := range values {
		first.SetFact(flowstate.NewFactKey(name), flowvalue.Constant(value))
	}
	witness.condition = c.printOperandCertificate(node, operand, first)
	witness.failure = pklineage.FirstWhileOrderedFailure(witness.cfg, at, uint64(statement), witness.condition)
	if witness.failure.Kind == pkexpr.OrderedNoFailure {
		return nil
	}
	if c.result == nil {
		retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 1), *witness)
	}
	return witness
}

func (c abstractCheckContext) reportFirstWhileOrderedFailure(at int, node flowcfg.Node, state flowstate.Reader) bool {
	var witness *firstWhileOrderedProof
	if c.outcomes != nil {
		if saved, ok := evidenceAt[firstWhileOrderedProof](c.outcomes, at); ok {
			witness = &saved
		}
	}
	if witness == nil && !c.outcomes.has(at, checkedFirstWhile) {
		witness = c.firstWhileOrderedFailure(at, node, state)
	}
	if witness == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	return c.reportOrderedFailure(node, runtimeFailureProof{firstWhile: witness, outcome: pkexpr.OrderedOutcome{Completion: pkexpr.CompletionFailed, Failure: witness.failure}})
}
