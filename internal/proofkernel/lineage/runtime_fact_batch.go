package lineage

// VerifyRuntimeFactLineageAtNodes verifies one fact at multiple nodes against
// the same source CFG and transitions.
func VerifyRuntimeFactLineageAtNodes(w RuntimeFactLineageWitness, nodes []int) []bool {
	results := make([]bool, len(nodes))
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.CFG.NamePolicy)
	if len(nodes) == 0 || !w.Value.Tracked() || fact == "" ||
		w.CFG.Authority != nil && !runtimeCFGSourceMatches(w.CFG) {
		return results
	}
	transitions, _, ok := runtimeFactTransitions(w, w.CFG.NamePolicy)
	if !ok {
		return results
	}
	conservative := runtimeFactConservativeCFG(w.CFG)
	compiled, reachable := compileRuntimeFactCFG(conservative)
	if compiled == nil {
		return results
	}
	verifier := runtimeFactLineageVerifier{
		compiled: compiled, nodes: conservative.Nodes, reachable: reachable, transitions: transitions,
		fact: fact, functionIdentity: w.CFG.FunctionIdentity, policy: w.CFG.NamePolicy,
		syntax: w.CFG.SyntaxPolicy, profile: w.CFG.Profile, authority: w.CFG.Authority,
		shadow: runtimeFactLineageShadowAuthority(w.CFG), requireShadow: w.CFG.Authority != nil,
	}
	for index, node := range nodes {
		if node < 0 || node >= len(reachable) || !reachable[node] {
			continue
		}
		verifier.failure = RuntimeFactLineageFailure{}
		if valid, _ := verifier.entry(node, w.Value); valid {
			results[index] = true
			continue
		}
		candidate := w
		candidate.Node = node
		results[index] = VerifyRuntimeFactLineage(candidate)
	}
	if w.CFG.Authority != nil && (!w.CFG.Authority.Valid() || !runtimeCFGSourceMatches(w.CFG)) {
		clear(results)
	}
	return results
}
