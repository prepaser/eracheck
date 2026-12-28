package lineage

import (
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"strings"
)

type runtimeCopySource struct {
	CFGCertificate
	snapshot runtimeAuthoritySnapshot
}

// RuntimeFactReads verifies assignment inputs on one immutable source graph.
// Each fact shares its verified (node, value) entries across all reads.
type RuntimeFactReads struct {
	cfg   *runtimeCopySource
	graph runtimeFactLineageVerifier
	facts map[string]*runtimeFactLineageVerifier
}

type runtimeCopyInput struct {
	cfg      *runtimeCopySource
	node     int
	fact     string
	value    Value
	ordered  bool
	effect   bool
	before   Value
	target   string
	identity string
}

func NewRuntimeFactReads(cfg CFGCertificate, lookup func(int, string) (RuntimeFactTransition, bool)) *RuntimeFactReads {
	if lookup == nil || cfg.Authority == nil || !runtimeCFGSourceMatches(cfg) || hasRuntimeFactFormBinding(cfg) {
		return nil
	}
	base := runtimeFactGraph(cfg)
	if base.compiled == nil {
		return nil
	}
	base.lookup = lookup
	snapshot := runtimeCopySource{CFGCertificate: base.certificate(), snapshot: snapshotRuntimeAuthority(cfg.Authority)}
	return &RuntimeFactReads{cfg: &snapshot, graph: base, facts: make(map[string]*runtimeFactLineageVerifier)}
}

func (r *RuntimeFactReads) Verify(at int, fact string, value Value) bool {
	if r == nil || r.cfg == nil || !value.Constant() || !r.cfg.snapshot.matches(r.graph.authority) {
		return false
	}
	fact = canonicalRuntimeFactLineageWithPolicy(fact, r.graph.policy)
	if fact == "" {
		return false
	}
	v := r.facts[fact]
	if v == nil {
		verifier := r.graph
		verifier.fact = fact
		v = &verifier
		r.facts[fact] = v
	}
	ok, _ := v.entry(at, value)
	if ok || v.transitions != nil || len(v.visiting) != 0 || len(v.nodes) > runtimeFactRefinementMaxNodes {
		return ok
	}
	// Edge refinement needs candidates from other paths, including skipped SIF bodies.
	v.transitions = make(map[int]RuntimeFactTransition)
	for i := range v.nodes {
		if transition, valid := v.transition(i); valid {
			v.transitions[i] = transition
		}
	}
	v.lookup = nil
	refined := refineRuntimeFactEdges(v, fact)
	if !refined.changed {
		return false
	}
	v.compiled, v.reachable = refined.compiled, refined.reachable
	v.reverse, v.visiting, v.verified = nil, nil, nil
	ok, _ = v.entry(at, value)
	return ok
}

func (v *runtimeFactLineageVerifier) transition(node int) (RuntimeFactTransition, bool) {
	if v.lookup == nil {
		t, ok := v.transitions[node]
		return t, ok
	}
	t, ok := v.lookup(node, v.fact)
	return t, ok && t.Node == node && validRuntimeFactTransition(t, v.fact, v.policy) &&
		runtimeFactTransitionContextCompatible(t, v.certificate())
}

func (r *RuntimeFactReads) BindCopy(w *RuntimeFactWitness, at int, fact string, value Value) bool {
	if !r.Verify(at, fact, value) {
		return false
	}
	w.copyInput = &runtimeCopyInput{cfg: r.cfg, node: at, fact: fact, value: value}
	return true
}

func (r *RuntimeFactReads) BindOrderedCopy(w *RuntimeFactWitness, at int, statement uint32, c pkexpr.ExprCertificate) bool {
	_, rhs, op, ok := summarySourceAssignmentParts(w.Source)
	if !ok || op != "=" || strings.TrimSpace(rhs) != strings.TrimSpace(c.Source) {
		return false
	}
	value, _, ok := r.replayOrdered(w, at, statement, c)
	if !ok || value != w.Value {
		return false
	}
	w.copyInput = &runtimeCopyInput{cfg: r.cfg, node: at, value: value, ordered: true}
	return true
}

func (r *RuntimeFactReads) BindOrderedEffect(w *RuntimeFactWitness, at int, statement uint32, c pkexpr.ExprCertificate) bool {
	if w.Kind != RuntimeFactNestedIncrement || w.NestedIncrement == nil {
		return false
	}
	statementWitness := w.NestedIncrement.Statement
	left, rhs, op, assigned := summarySourceAssignmentParts(w.Source)
	output := false
	destination := ""
	if assigned {
		if op != "=" || strings.TrimSpace(rhs) != strings.TrimSpace(c.Source) || !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
			if expr.node().kind != sourceIdentifier || w.NamePolicy.Equal(NameVariables, expr.symbol(), w.Target) ||
				!simpleNestedDeclaration(expr.symbol(), statementWitness.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
				return false
			}
			destination = expr.symbol()
			return true
		}) {
			return false
		}
	} else {
		command, raw := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
		output = valueOutput(command)
		if command != "IF" && command != "ELSEIF" && command != "SIF" && !output || strings.TrimSpace(raw) != strings.TrimSpace(c.Source) {
			return false
		}
		if output && !outputCommandAvailable(command, statementWitness.Profile, 1) {
			return false
		}
	}
	if !simpleNestedDeclaration(w.Target, statementWitness.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return false
	}
	function, ok := nestedIncrementSourceAuthenticated(*w, destination)
	if !ok || output && nestedIncrementSkipState(*w, function) != runtimeSkipOff {
		return false
	}
	_, writes, ok := r.replayOrdered(w, at, statement, c)
	if !ok {
		return false
	}
	var after Value
	found := false
	for name, value := range writes {
		if w.NamePolicy.Equal(NameVariables, name, w.Target) {
			after, found = value, true
			break
		}
	}
	if !found {
		after = w.Previous
	}
	if after != w.Value {
		return false
	}
	before := false
	for _, node := range c.Nodes {
		if node.Kind == pkexpr.ExprFact && w.NamePolicy.Equal(NameVariables, node.Symbol, w.Target) && node.Value == w.Previous {
			before = true
			break
		}
	}
	if !before {
		return false
	}
	w.copyInput = &runtimeCopyInput{cfg: r.cfg, node: at, fact: w.Fact, target: w.Target, identity: w.FunctionIdentity, value: after, ordered: true, effect: true, before: w.Previous}
	return true
}

func (r *RuntimeFactReads) replayOrdered(w *RuntimeFactWitness, at int, statement uint32, c pkexpr.ExprCertificate) (Value, map[string]Value, bool) {
	if r == nil || r.cfg == nil || at < 0 || at >= len(r.cfg.Nodes) || r.cfg.Nodes[at].Source != w.Source ||
		c.Profile != r.cfg.Profile || c.NamePolicy.Revision() != r.cfg.NamePolicy.Revision() || c.SyntaxPolicy.Revision() != r.cfg.SyntaxPolicy.Revision() ||
		c.ArrayCatalogDigest != r.cfg.Authority.SourceDigest() || c.SourceRoot != 0 && c.SourceRoot != c.Root {
		return Unknown(), nil, false
	}
	context, ok := c.EvaluationSources.(pkexpr.EvaluationContextReader)
	if !ok {
		return Unknown(), nil, false
	}
	digest, identity, ok := context.LookupEvaluationContext(statement)
	source, found := c.EvaluationSources.LookupEvaluationSource(statement)
	if !ok || !found || digest != r.cfg.Authority.SourceDigest() || identity != r.cfg.FunctionIdentity || source != w.Source {
		return Unknown(), nil, false
	}
	for _, node := range c.Nodes {
		if node.Kind != pkexpr.ExprFact {
			continue
		}
		if node.Provenance != pkexpr.MutableFactProvenance || !node.Present || !node.Value.Constant() || c.Facts == nil {
			return Unknown(), nil, false
		}
		fact, present := c.Facts.Lookup(node.Symbol)
		if !present || fact.Value != node.Value || fact.Auth == "" || fact.Auth != node.Auth || !r.Verify(at, node.Symbol, node.Value) {
			return Unknown(), nil, false
		}
	}
	value, writes, complete, _ := pkexpr.ReplayOrderedNumericExpression(c, nil)
	return value, writes, complete
}

func (input *runtimeCopyInput) matches(cfg CFGCertificate) bool {
	if input.cfg == nil || input.cfg.Authority != cfg.Authority || !sameRuntimeCFGContext(input.cfg.CFGCertificate, cfg) {
		return false
	}
	return len(input.cfg.Nodes) == len(cfg.Nodes) && input.cfg.Nodes[input.node].Source == cfg.Nodes[input.node].Source
}

func (input *runtimeCopyInput) validFor(w RuntimeFactWitness) bool {
	if input.cfg == nil || !input.cfg.snapshot.matches(input.cfg.Authority) || input.cfg.Nodes[input.node].Source != w.Source ||
		input.cfg.NamePolicy.Revision() != w.NamePolicy.Revision() || input.cfg.SyntaxPolicy.Revision() != w.SyntaxPolicy.Revision() {
		return false
	}
	return !input.effect || w.NestedIncrement != nil && input.fact == w.Fact && input.target == w.Target && input.identity == w.FunctionIdentity &&
		input.cfg.FunctionIdentity == w.FunctionIdentity && input.cfg.Authority == w.NestedIncrement.Statement.Authority && input.cfg.Profile == w.NestedIncrement.Statement.Profile
}
