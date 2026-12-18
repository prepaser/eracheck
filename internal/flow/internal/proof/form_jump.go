package proof

import (
	"slices"
	"strconv"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/form"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// Prove every target against the graph before pruning any of its edges.
func refineFormJumps(config cfgAnalysisConfig, v *runtimeFactLineageVerifier, bindings map[int]graph.Node) bool {
	if v.proof == nil {
		return false
	}
	var refined []flowcfg.Node
	type candidate struct {
		at    int
		facts []application.FormFact
		proof *application.FormTargetProof
	}
	var jumps []candidate
	for i, node := range v.nodes {
		if node.FormLabel == nil || node.FormLabel.Exact() || node.UncertainOperands || v.edges[i].Len() == 0 {
			continue
		}
		if _, bound := bindings[i]; bound {
			continue
		}
		ir := flowcfg.CfgNodeIR(node)
		target, parts, _, ok := ir.CachedFormTarget()
		if !ok || target.Operation != model.FormOperationGoto || ir.ConditionalPresence() {
			continue
		}
		state, reached := v.states.Reader(i)
		if !reached || !flowstate.FormTargetReaderSupported(state) {
			continue
		}
		if !stableFormOperands(node, parts, state) {
			continue
		}
		recording := &floweval.RecordingStateReader{Source: state}
		resolver := form.Resolver{Names: config.namePolicy, Tokens: flowcfg.CfgNodeSyntaxPolicy(node)}
		resolver.IntegerCall = func(name string, args []int) (int, bool) {
			n, ok := graph.ConstantFormBuiltin(v.proof.CfgAuthority, resolver.Names, resolver.Tokens, v.proof.Profile, name, args)
			if ok {
				recording.Record(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix+name), flowvalue.Unknown(), false)
			}
			return n, ok
		}
		resolver.Variable = func(name string) (value.Value, bool) {
			name = flowcertificate.ScopedVariableName(recording, config.namePolicy, name)
			if target, character, known := flowstate.CharacterScalarTarget(recording, name); character {
				if !known || v.proof.Runtime.SystemNoTarget != model.TriDisabled {
					return value.Unknown(), true
				}
				name = target
			}
			fact, ok := recording.LookupFact(flowstate.NewFactKey(name))
			if !ok {
				return value.Unknown(), true
			}
			return flowcertificate.KernelProofValue(fact), true
		}
		resolver.Element = func(name string, indexes []int) (value.Value, bool) {
			name = flowcertificate.ScopedVariableName(recording, config.namePolicy, name)
			var key strings.Builder
			key.WriteString(storage.ArrayPrefix)
			key.WriteString(name)
			for _, index := range indexes {
				key.WriteByte(':')
				key.WriteString(strconv.Itoa(index))
			}
			fact, ok := recording.LookupFact(flowstate.NewFactKey(key.String()))
			if !ok {
				return value.Unknown(), true
			}
			return flowcertificate.KernelProofValue(fact), true
		}
		resolved := resolver.Resolve(node.Operands())
		if !resolved.Exact() || len(recording.Facts) == 0 {
			continue
		}
		name := resolved.Target
		if refined == nil {
			refined = slices.Clone(v.nodes[:len(v.nodes)-1])
		}
		refined[i].FormLabel = &form.Binding{Target: name, Lookup: node.FormLabel.Lookup}
		jumps = append(jumps, candidate{at: i, facts: recording.Facts})
	}
	if len(jumps) == 0 {
		return false
	}
	cfg := flowcfg.CompileFunctionWithOptions(refined, config.available, config.nonReturningTargets, config.closedProfile, config.engine, config.namePolicy)
	flowcfg.ApplySIFEdges(cfg.Nodes, cfg.Edges, cfg.SkipEdges)
	flowcfg.ApplyLoopTransfers(cfg.Nodes, cfg.Edges)
	// The speculative graph only identifies candidates. Verify them all on the original graph.
	batch := formProofBatch{verifier: v}
	for j := range jumps {
		jump := &jumps[j]
		i := jump.at
		if narrowsEdges(cfg.Edges[i], v.edges[i]) {
			batch.add(i, refined[i].FormLabel.Target, jump.facts, &jump.proof)
		}
	}
	batch.flush()
	changed := false
	for _, jump := range jumps {
		if jump.proof == nil {
			continue
		}
		i := jump.at
		bindings[i] = graph.Node{Source: v.nodes[i].Text(), Target: refined[i].FormLabel.Target, DynamicTarget: true, FormTarget: jump.proof.Binding()}
		v.edges[i] = cfg.Edges[i]
		v.nodes[i].FormLabel = refined[i].FormLabel
		changed = true
	}
	return changed
}

func narrowsEdges(next, previous flowgraph.EdgeSet) bool {
	if next.Len() >= previous.Len() {
		return false
	}
	for i := 0; i < next.Len(); i++ {
		if !previous.Has(next.At(i)) {
			return false
		}
	}
	return true
}

func stableFormOperands(node flowcfg.Node, parts []model.FormPartRecord, state flowstate.Reader) bool {
	ir := flowcfg.CfgNodeIR(node)
	for _, part := range parts {
		if part.Expression == 0 {
			continue
		}
		operand, ok := ir.Model.Reader.Operand(part.Expression)
		if !ok || !operand.Parsed() || floweval.ExpressionHasStateMutation(ir.Model.Arena, operand.Expr) || floweval.ExpressionHasUnsafeCall(ir.Model.Arena, operand.Expr, state) {
			return false
		}
	}
	return true
}
