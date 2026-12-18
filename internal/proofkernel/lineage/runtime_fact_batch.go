package lineage

// VerifyRuntimeFactLineageAtNodes verifies one fact at multiple nodes against
// the same source CFG and transitions.
func VerifyRuntimeFactLineageAtNodes(w RuntimeFactLineageWitness, nodes []int) []bool {
	results := make([]bool, len(nodes))
	if len(nodes) == 0 || len(w.CFG.Nodes) == 0 {
		return results
	}
	w.Node = 0
	verifier, failure := prepareRuntimeFactLineage(w)
	if failure.Kind != 0 {
		return results
	}
	for i, node := range nodes {
		w.Node = node
		results[i] = verifier.verify(w, false, nil).Verified
	}
	if w.CFG.Authority != nil && !runtimeCFGSourceMatches(w.CFG) {
		clear(results)
	}
	return results
}

// RuntimeFactPredecessors lets a producer select relevant transitions. Verification
// rebuilds the graph independently and rejects any missing predecessor evidence.
func RuntimeFactPredecessors(cfg CFGCertificate) func(int) []uint32 {
	graph := runtimeFactGraph(cfg)
	return graph.predecessors
}

type batchGraphKey struct {
	nodes     *Node
	count     int
	function  string
	policy    NamePolicy
	syntax    SyntaxPolicy
	profile   EngineProfile
	authority *CFGAuthority
}

type batchFactKey struct {
	name        string
	transitions *RuntimeFactTransition
	size        int
}

// VerifyRuntimeFactLineages shares the graph only within one synchronous batch.
// Value proofs share a verifier only for identical fact and transition inputs.
func VerifyRuntimeFactLineages(witnesses []RuntimeFactLineageWitness) []bool {
	results := make([]bool, len(witnesses))
	graphs := make(map[batchGraphKey]map[batchFactKey][]int)
	for i, w := range witnesses {
		cfg := w.CFG
		if w.Node < 0 || w.Node >= len(cfg.Nodes) || !w.Value.Tracked() || len(w.Transitions) == 0 {
			continue
		}
		key := batchGraphKey{&cfg.Nodes[0], len(cfg.Nodes), cfg.FunctionIdentity, cfg.NamePolicy, cfg.SyntaxPolicy, cfg.Profile, cfg.Authority}
		if graphs[key] == nil {
			graphs[key] = make(map[batchFactKey][]int)
		}
		fact := batchFactKey{w.Fact, &w.Transitions[0], len(w.Transitions)}
		graphs[key][fact] = append(graphs[key][fact], i)
	}
	for _, groups := range graphs {
		verifyRuntimeFactGroups(witnesses, groups, results)
	}
	return results
}

func verifyRuntimeFactGroups(witnesses []RuntimeFactLineageWitness, groups map[batchFactKey][]int, results []bool) {
	var base runtimeFactLineageVerifier
	var cfg CFGCertificate
	for _, indexes := range groups {
		w := witnesses[indexes[0]]
		if base.compiled == nil {
			cfg = w.CFG
			if cfg.Authority != nil && !runtimeCFGSourceMatches(cfg) {
				return
			}
			base = runtimeFactGraph(cfg)
			if base.compiled == nil {
				return
			}
		}
		verifier := base
		verifier.fact = canonicalRuntimeFactLineageWithPolicy(w.Fact, cfg.NamePolicy)
		if verifier.fact == "" {
			continue
		}
		transitions, _, ok := runtimeFactTransitions(w, cfg.NamePolicy)
		if !ok {
			continue
		}
		verifier.transitions = transitions
		for _, index := range indexes {
			results[index] = verifier.verify(witnesses[index], false, nil).Verified
		}
	}
	if cfg.Authority != nil && !runtimeCFGSourceMatches(cfg) {
		for _, indexes := range groups {
			for _, index := range indexes {
				results[index] = false
			}
		}
	}
}
