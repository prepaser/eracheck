package proof

import (
	"strings"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

type terminalFactBatchKey struct {
	name, owner string
	value       int
}

type terminalFactBatch struct {
	formatted *pklineage.FormattedCallVerifier
	verifier  *runtimeFactLineageVerifier
	states    flowcfg.States
	calls     []conditionalTerminalCall
	disabled  bool
	results   map[terminalFactBatchKey]map[int]bool
}

func newTerminalFactBatch(verifier *runtimeFactLineageVerifier, states flowcfg.States, calls []conditionalTerminalCall) *terminalFactBatch {
	b := &terminalFactBatch{verifier: verifier, states: states, calls: calls, results: make(map[terminalFactBatchKey]map[int]bool)}
	for _, node := range verifier.nodes {
		switch node.Command() {
		case "FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "BREAK", "CONTINUE":
			b.disabled = true
		}
	}
	return b
}

func (b *terminalFactBatch) Verify(index int, state flowstate.Reader, name string) bool {
	fallback := func() bool { valid, _, _, _ := b.verifier.VerifyIncomingFact(index, state, name, false); return valid }
	value, found := state.LookupFact(flowstate.NewFactKey(name))
	if b.disabled || !found || !value.IsConstant() || strings.ContainsAny(name, ":@") || floweval.CharacterArrayIdentityFact(name) || flowstate.ClassifyFactFamily(name) == flowstate.FactResource {
		return fallback()
	}
	key := terminalFactBatchKey{name: name, value: value.Min, owner: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(b.verifier.nodes[index]))}
	results, ok := b.results[key]
	if !ok {
		results = b.build(key, value)
		b.results[key] = results
	}
	if valid, ok := results[index]; ok {
		return valid
	}
	return fallback()
}

func (b *terminalFactBatch) build(key terminalFactBatchKey, value flowvalue.Value) map[int]bool {
	results := make(map[int]bool)
	eligible := make(map[int]bool)
	origin := false
	for i, node := range b.verifier.nodes {
		if node.Kind() == model.StatementFunction {
			origin = false
		}
		if origin && flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)) == key.owner {
			eligible[i] = true
		}
		assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment()
		if !ok || assignment.Operator != "=" {
			continue
		}
		assigned, ok := b.verifier.ExactAssignedOriginValue(i, key.name)
		if ok && lineageValueIncluded(assigned, value) {
			origin = true
		}
	}
	var nodes []int
	for _, call := range b.calls {
		if !eligible[call.index] {
			continue
		}
		state, reached := b.states.Reader(call.index)
		if !reached {
			continue
		}
		current, found := state.LookupFact(flowstate.NewFactKey(key.name))
		if found && flowvalue.SameProofValue(current, value) {
			nodes = append(nodes, call.index)
		}
	}
	if len(nodes) == 0 {
		return results
	}
	witness, ok := b.verifier.RuntimeFactLineageWitness(nodes[0], key.name, value)
	if !ok {
		return results
	}
	valid := pklineage.VerifyRuntimeFactLineageAtNodes(witness, nodes)
	for i, node := range nodes {
		results[node] = valid[i]
	}
	return results
}
