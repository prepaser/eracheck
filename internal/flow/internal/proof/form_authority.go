package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	"slices"
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (v runtimeFactLineageVerifier) FormTargetProof(node flowcfg.Node, target string, facts []application.FormFact) *application.FormTargetProof {
	if v.proof == nil {
		return nil
	}
	at := -1
	if v.lineage != nil {
		if v.lineage.locations == nil {
			v.lineage.locations = make(map[flowir.Location]int, len(v.nodes))
			for index, current := range v.nodes {
				location := current.Location()
				if _, exists := v.lineage.locations[location]; !exists {
					v.lineage.locations[location] = index
				}
			}
		}
		if index, found := v.lineage.locations[node.Location()]; found {
			at = index
		}
	} else {
		for index, current := range v.nodes {
			if current.Location() == node.Location() {
				at = index
				break
			}
		}
	}
	if at < 0 {
		return nil
	}
	witness := pkclaims.FormTargetWitness{
		CFG: graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		},
		Profile: v.proof.Profile, Context: v.proof.Context, RequireSourceDeclarations: true,
		Node: at, Target: target, Facts: facts,
	}
	owner := v.proof.Evidence.Owner(model.StatementID(flowcfg.CfgNodeIR(node).Index()))
	for _, function := range v.proof.Evidence.Functions {
		if flowir.StateName(v.proof.NamePolicy, pkpolicy.NameFunctions, function.Name) == owner {
			if record := v.proof.Reader.StatementRef(function.Range.Start); record != nil {
				witness.Header = v.proof.Reader.Text(record.Text)
			}
			break
		}
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return nil
	}
	for _, fact := range facts {
		if strings.HasPrefix(fact.Name, "$FUNC:") {
			reader := floweval.RecordingStateReader{Source: state}
			if bundle, ok := reader.LookupSummary(strings.TrimPrefix(fact.Name, "$FUNC:")); ok {
				if witness.Summaries == nil {
					witness.Summaries = map[string]pksummary.SummaryCallCapability{}
				}
				witness.Summaries[strings.TrimPrefix(fact.Name, "$FUNC:")] = bundle
			}
			continue
		}
		name := flowcertificate.RuntimeLocalEvidenceKey(owner, fact.Name, v.proof.NamePolicy)
		if catalog := v.proof.DeclarationCatalog(); catalog != nil {
			scope := ""
			if v.proof.Evidence.Local[name] {
				scope = owner
			}
			if authority, ok := catalog.IssueConstDeclaration(scope, fact.Name, fact.Value); ok {
				witness.ConstAuthorities = append(witness.ConstAuthorities, authority)
			}
		}
		if value, ok := state.LookupFact(flowstate.NewFactKey(fact.Name)); ok {
			if lineage, valid := v.RuntimeFactLineageWitness(at, fact.Name, value); valid {
				lineage.CFG.NamePolicy = witness.CFG.NamePolicy
				lineage.CFG.FunctionIdentity = witness.CFG.FunctionIdentity
				witness.Lineages = append(witness.Lineages, lineage)
			}
		}
	}
	return pkclaims.IssueFormTargetProof(witness)
}

func (v runtimeFactLineageVerifier) ExistingFormTargetProof(node flowcfg.Node, target string, facts []application.FormFact) *application.FormTargetProof {
	if v.proof == nil {
		return nil
	}
	for _, invocation := range v.invocations[node.Location()] {
		if invocation.Target != target {
			continue
		}
		seed := AuthenticatedSummaryFormSeed(node, invocation)
		if seed == nil || !slices.Equal(seed.Proof.Facts, facts) {
			continue
		}
		ir := flowcfg.CfgNodeIR(node)
		cfg := graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir), NamePolicy: v.proof.NamePolicy}
		at := -1
		for index, current := range v.nodes {
			if current.Location() == node.Location() {
				at = index
				break
			}
		}
		if at < 0 || seed.Proof.FunctionIdentity() != cfg.FunctionIdentity || !seed.Proof.Binding().MatchesNode(pksummary.FormSourceHash(cfg), node.Text(), at) {
			continue
		}
		if application.VerifyFormTargetProofInWithProfile(application.FormTargetNamespace(node.Command()), node.Operands(), target, seed.Proof, v.proof.Profile, v.proof.NamePolicy) {
			return seed.Proof
		}
	}
	return nil
}
