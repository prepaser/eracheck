package proof

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func bindAbsentOptionalFormCalls(nodes []flowcfg.Node, calls []flowcall.Call, verifier *runtimeFactLineageVerifier, closed bool) bool {
	if !closed || verifier == nil || verifier.proof == nil {
		return false
	}
	var locations map[flowir.Location]int
	changed := false
	for _, call := range calls {
		if !call.Optional || call.TargetDefined || call.FormSeed == nil || call.FormSeed.Proof == nil {
			continue
		}
		if locations == nil {
			locations = make(map[flowir.Location]int, len(nodes))
			for index, node := range nodes {
				if _, found := locations[node.Location()]; !found {
					locations[node.Location()] = index
				}
			}
		}
		index, found := locations[call.At]
		if !found || nodes[index].AbsentFormCall != nil {
			continue
		}
		if bindAbsentOptionalFormCall(nodes, index, call.Target, call.FormSeed.Proof, verifier) {
			changed = true
		}
	}
	for index, node := range nodes {
		if node.AbsentFormCall != nil || node.Command() != "TRYCALLFORM" && node.Command() != "TRYCCALLFORM" && node.Command() != "TRYCALLFORMF" && node.Command() != "TRYJUMPFORM" && node.Command() != "TRYCJUMPFORM" {
			continue
		}
		target := pksyntax.FormName(node.Operands(), verifier.proof.SyntaxPolicy)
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
		proof := verifier.FormTargetProof(node, target, nil)
		if proof == nil {
			continue
		}
		if bindAbsentOptionalFormCall(nodes, index, target, proof, verifier) {
			changed = true
		}
	}
	return changed
}

func bindAbsentOptionalFormCall(nodes []flowcfg.Node, index int, target string, proof *application.FormTargetProof, verifier *runtimeFactLineageVerifier) bool {
	node := nodes[index]
	identity := flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node))
	shapes, ok := flowcfg.OptionalCallShapes(node, verifier.proof)
	if !ok {
		return false
	}
	hash := engine.FormSourceHash(graph.CFGCertificate{Nodes: verifier.SourceNodes(), FunctionIdentity: identity, NamePolicy: verifier.proof.NamePolicy})
	node.OptionalTargetAbsent = true
	node.AbsentFormCall = &flowcfg.AbsentFormCall{Target: target, Proof: proof, SourceHash: hash, Node: index, FunctionIdentity: identity, Shapes: shapes}
	if !flowcfg.AbsentOptionalCallPreserves(node, verifier.proof) {
		return false
	}
	nodes[index] = node
	return true
}
