package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

// Summary dependencies are source-bound capabilities, not mutable facts.
// Caller-side values still require independent reaching-definition proofs.
func incomingCertifiedSummaryDependencies(
	dependencies string,
	state flowstate.Reader,
	effects map[string]flowcall.Summary,
) (map[string]bool, bool) {
	return IncomingCertifiedSummaryDependenciesBound(dependencies, state, effects, nil)
}

func IncomingCertifiedSummaryDependenciesBound(
	dependencies string,
	state flowstate.Reader,
	effects map[string]flowcall.Summary,
	formalBindings map[string]bool,
) (map[string]bool, bool) {
	pending := map[string]bool{}
	policy := flowstate.ReaderIdentifierPolicy(state)
	parts := strings.Split(dependencies, "\x1f")
	linked := make(map[string]*pksummary.SummaryCapability)
	for _, dependency := range parts {
		if !strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix) {
			continue
		}
		name := flowir.FunctionReferenceName(policy, strings.TrimPrefix(dependency, flowvalue.FunctionDependencyPrefix))
		if name == "" {
			return nil, false
		}
		summary, ok := effects[name]
		if !ok || !certifiedSummaryCallDependency(name, summary, state) {
			return nil, false
		}
		linked[name] = summary.Capability
	}
	for _, dependency := range parts {
		if dependency == "" {
			continue
		}
		if !addCertifiedSummaryDependency(dependency, state, effects, pending, linked, formalBindings) {
			return nil, false
		}
	}
	return pending, true
}

func CertifiedBranchReturnDependency(expression flowir.ExprRef, name string, state flowstate.Reader) bool {
	if expression.Arena == nil || !expression.Arena.Contains(expression.ID) || state == nil {
		return false
	}
	policy := flowcertificate.SummaryArenaNamePolicy(expression.Arena)
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !expression.Arena.Contains(id) {
			return false
		}
		node := expression.Arena.NodeAt(id)
		if node.Kind == model.ExprCall && flowir.FunctionReferenceName(policy, expression.Arena.SymbolValue(node.Symbol())) == name {
			args := nodeArgsFromExpression(expression.Arena, node)
			if _, ok := evalCertifiedBranchReturn(
				abstractCallIR{arena: expression.Arena, name: name, args: args},
				Context{Reader: state}, name,
			); ok {
				return true
			}
			return false
		}
		switch node.Kind {
		case model.ExprUnary:
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) || visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) || visit(node.Right) || visit(node.Third)
		case model.ExprArray:
			for index := range int(node.Count) {
				if visit(expression.Arena.ArgumentAt(int(node.Left) + index)) {
					return true
				}
			}
		}
		return false
	}
	return visit(expression.ID)
}

func nodeArgsFromExpression(arena *flowir.Arena, node model.ExprNode) []model.ExprID {
	if arena == nil || node.Count == 0 {
		return nil
	}
	return arena.ArgSpan(node.Left, node.Count)
}

func addCertifiedSummaryDependency(
	dependency string,
	state flowstate.Reader,
	effects map[string]flowcall.Summary,
	pending map[string]bool,
	linked map[string]*pksummary.SummaryCapability,
	formalBindings map[string]bool,
) bool {
	if !strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix) {
		if strings.HasPrefix(dependency, flowvalue.AbstractArrayPrefix) {
			if flowvalue.ExactOrdinaryArrayFact(dependency) || CharacterArrayIdentityFact(dependency) {
				if state != nil {
					if value, ok := state.LookupFact(flowstate.NewFactKey(dependency)); ok && value.Tracked() {
						pending[dependency] = true
						return true
					}
				}
			}
			for _, capability := range linked {
				if formalBindings[dependency] && capability.CertifiesAnyFormalDependency() {
					pending[dependency] = true
					return true
				}
				if capability.CertifiesObservedDependency(dependency) {
					pending[dependency] = true
					return true
				}
			}
			return false
		}
		if strings.HasPrefix(dependency, "$") {
			return false
		}
		if len(linked) != 0 {
			certified := false
			constrained := false
			for _, capability := range linked {
				if capability.CertifiesGlobalDependency(dependency) {
					certified = true
				}
				if capability.CertifiesAnyFormalDependency() {
					if formalBindings[dependency] {
						certified = true
					} else {
						constrained = true
					}
				}
				if capability.HasCertifiedGlobalDependency() || capability.HasCertifiedGlobalElementDependency() ||
					capability.CertifiesAnyFormalDependency() {
					constrained = true
				}
			}
			if constrained && !certified {
				return false
			}
		}
		pending[dependency] = true
		return true
	}

	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), strings.TrimPrefix(dependency, flowvalue.FunctionDependencyPrefix))
	if name == "" {
		return false
	}
	return certifiedSummaryCallDependency(name, effects[name], state)
}

func certifiedSummaryCallDependency(name string, summary flowcall.Summary, state flowstate.Reader) bool {
	if summary.Capability == nil || !summary.Capability.Valid() ||
		!summary.SourceRevision.Valid() || !summary.Capability.ValidForRevision(summary.SourceRevision) ||
		!summary.MayReturn || summary.ReturnState == flowcall.FunctionReturnNever {
		return false
	}
	if state == nil {
		return false
	}
	if summary.Certified&flowcall.SummaryCertifiedReturnValue != 0 && summary.ReturnValue.Tracked() {
		value, ok := state.LookupFact(flowstate.NewFactKey(flowvalue.FunctionDependencyPrefix + name))
		if ok && value.Tracked() && value.Dependencies == "" && summary.ReturnValue.Dependencies == "" && flowvalue.SameProofValue(value, summary.ReturnValue) &&
			summary.Capability.CertifiesLiteralReturn(name, flowcertificate.KernelProofValue(value)) {
			return true
		}
	}
	if summary.Certified&(flowcall.SummaryCertifiedReturnExpression|flowcall.SummaryCertifiedDependencies|flowcall.SummaryCertifiedPurity) !=
		flowcall.SummaryCertifiedReturnExpression|flowcall.SummaryCertifiedDependencies|flowcall.SummaryCertifiedPurity ||
		!summary.Capability.CertifiesSummaryExpression(name) {
		return false
	}
	fact, ok := state.LookupFact(flowstate.NewFactKey("$SUMMARY:" + name))
	return ok && fact.Kind == flowvalue.StringValue && fact.Text != "" &&
		fact.Text == summary.Capability.SummaryExpression()
}
