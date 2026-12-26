package proof

import (
	"slices"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/form"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func bindAbsentOptionalFormCalls(nodes []flowcfg.Node, calls []flowcall.Call, verifier *runtimeFactLineageVerifier, config cfgAnalysisConfig, bindings map[int]graph.Node) bool {
	if !config.closedProfile || verifier == nil || verifier.proof == nil {
		return false
	}
	batch := formProofBatch{verifier: verifier}
	changed := false
	var catchNodes []int
	bind := func(index int, target string, proof *application.FormTargetProof) {
		if !batch.bindAbsentOptionalFormCall(nodes, index, target, proof) {
			return
		}
		changed = true
		if node := nodes[index]; node.Plan().ConditionalCall {
			bindings[index] = graph.Node{Source: node.Text(), Target: target, DynamicTarget: true, FormTarget: proof.Binding()}
			catchNodes = append(catchNodes, index)
		}
	}
	for _, call := range calls {
		if !call.Optional || call.TargetDefined || call.FormSeed == nil || call.FormSeed.Proof == nil {
			continue
		}
		if index := verifier.formNodeIndex(call.At); index >= 0 && nodes[index].AbsentFormCall == nil {
			bind(index, call.Target, call.FormSeed.Proof)
		}
	}
	for index, node := range nodes {
		plan := node.Plan()
		if node.AbsentFormCall != nil || plan.Call != contracts.CallForm || !plan.OptionalCall {
			continue
		}
		target := pksyntax.FormName(node.Operands(), verifier.proof.SyntaxPolicy)
		if !model.IsFunctionIdentifier(target) {
			binding := (form.Resolver{Names: config.namePolicy, Tokens: verifier.proof.SyntaxPolicy}).Resolve(node.Operands())
			if binding.Exact() {
				target = binding.Target
			}
		}
		if !model.IsFunctionIdentifier(target) {
			continue
		}
		if verifier.proof.CfgAuthority == nil || !verifier.proof.CfgAuthority.Valid() {
			continue
		}
		present, known := verifier.proof.CfgAuthority.FunctionAvailability().Resolve(pkpolicy.NameFunctions, target)
		if !known {
			continue
		}
		if present {
			if node.Command() != "TRYCALLFORMF" || verifier.proof.Profile != pkvalue.EngineEmueraEM {
				continue
			}
			if !flowcfg.OptionalMethodBindingRejected(node, target, verifier.proof) {
				continue
			}
		}
		if proof := verifier.FormTargetProof(node, target, nil); proof != nil {
			bind(index, target, proof)
		}
	}
	if len(catchNodes) > 0 {
		speculative := slices.Clone(nodes[:len(nodes)-1])
		for _, i := range catchNodes {
			speculative[i].Target = nodes[i].AbsentFormCall.Target
		}
		compiled := flowcfg.CompileFunctionWithOptions(speculative, config.available, config.nonReturningTargets, config.closedProfile, config.engine, config.namePolicy)
		flowcfg.ApplySIFEdges(compiled.Nodes, compiled.Edges, compiled.SkipEdges)
		flowcfg.ApplyLoopTransfers(compiled.Nodes, compiled.Edges)
		for _, i := range catchNodes {
			if narrowsEdges(compiled.Edges[i], verifier.edges[i]) {
				verifier.edges[i] = compiled.Edges[i]
			}
		}
	}
	return changed
}

func (b *formProofBatch) bindAbsentOptionalFormCall(nodes []flowcfg.Node, index int, target string, proof *application.FormTargetProof) bool {
	verifier := b.verifier
	node := nodes[index]
	if node.UncertainOperands {
		return false
	}
	identity := flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node))
	hash := b.sourceHash(identity)
	var slots map[string]pkexpr.SystemSlotProof
	owner := flowir.StatementFunctionOwner(flowcfg.CfgNodeIR(node))
	for _, fact := range proof.Facts {
		name := storage.ParseFact(fact.Name).Base
		base, _, qualified := storage.SplitQualifiedName(name)
		if !qualified {
			base = name
		}
		if _, system := contracts.SystemVariable(base); !system || name == "" || slots[name].Statement() != 0 {
			continue
		}
		slot, valid := verifier.proof.CertificateSystemSlotProof(owner, name, model.StatementID(flowcfg.CfgNodeIR(node).Index()))
		if valid {
			if slots == nil {
				slots = make(map[string]pkexpr.SystemSlotProof)
			}
			slots[name] = slot
		}
	}
	node.OptionalTargetAbsent = true
	node.AbsentFormCall = &flowcfg.AbsentFormCall{Target: target, Proof: proof, SourceHash: hash, Node: index, FunctionIdentity: identity, Slots: slots}
	if !flowcfg.AbsentOptionalCallPreserves(node, verifier.proof) {
		return false
	}
	nodes[index] = node
	return true
}
