package lineage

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
	cfg   *runtimeCopySource
	node  int
	fact  string
	value Value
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

func (input *runtimeCopyInput) matches(cfg CFGCertificate) bool {
	if input.cfg == nil || input.cfg.Authority != cfg.Authority || !sameRuntimeCFGContext(input.cfg.CFGCertificate, cfg) {
		return false
	}
	return len(input.cfg.Nodes) == len(cfg.Nodes) && input.cfg.Nodes[input.node].Source == cfg.Nodes[input.node].Source
}

func (input *runtimeCopyInput) validFor(w RuntimeFactWitness) bool {
	return input.cfg != nil && input.cfg.snapshot.matches(input.cfg.Authority) && input.cfg.Nodes[input.node].Source == w.Source &&
		input.cfg.NamePolicy.Revision() == w.NamePolicy.Revision() && input.cfg.SyntaxPolicy.Revision() == w.SyntaxPolicy.Revision()
}
