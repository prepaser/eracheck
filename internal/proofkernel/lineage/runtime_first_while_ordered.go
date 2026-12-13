package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func FirstWhileOrderedFailure(cfg CFGCertificate, at int, statement uint64, certificate expr.ExprCertificate) expr.OrderedRuntimeFailure {
	_, values, ok := firstLoopEntry(cfg, at, statement, "WHILE", "WEND")
	if !ok || certificate.EvaluationSources == nil || certificate.Profile != cfg.Profile ||
		certificate.NamePolicy.Revision() != cfg.NamePolicy.Revision() || certificate.SyntaxPolicy.Revision() != cfg.SyntaxPolicy.Revision() {
		return expr.OrderedRuntimeFailure{}
	}
	context, ok := certificate.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return expr.OrderedRuntimeFailure{}
	}
	digest, identity, bound := context.LookupEvaluationContext(uint32(statement))
	source, found := certificate.EvaluationSources.LookupEvaluationSource(uint32(statement))
	command, operand := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
	if !bound || !found || digest != cfg.Authority.SourceDigest() || identity != cfg.FunctionIdentity ||
		command != "WHILE" || syntax.TrimSpace(operand, cfg.SyntaxPolicy) != syntax.TrimSpace(certificate.Source, cfg.SyntaxPolicy) ||
		source != cfg.Nodes[at].Source || certificate.Facts == nil {
		return expr.OrderedRuntimeFailure{}
	}
	for _, node := range certificate.Nodes {
		if node.Kind != expr.ExprFact {
			continue
		}
		name, valid := cfg.NamePolicy.Normalize(policy.NameVariables, node.Symbol)
		initial, present := values[name]
		fact, found := certificate.Facts.Lookup(node.Symbol)
		if !valid || !present || !found || node.Provenance != expr.MutableFactProvenance || fact.Value != expr.Constant(initial) || node.Value != fact.Value {
			return expr.OrderedRuntimeFailure{}
		}
	}
	_, _, _, failure := expr.ReplayOrderedNumericExpression(certificate, nil)
	if !cfg.Authority.Valid() {
		return expr.OrderedRuntimeFailure{}
	}
	return failure
}
