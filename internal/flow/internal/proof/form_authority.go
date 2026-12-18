package proof

import (
	"crypto/sha256"
	"slices"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func (v runtimeFactLineageVerifier) formNodeIndex(location flowir.Location) int {
	if v.lineage == nil {
		for index, current := range v.nodes {
			if current.Location() == location {
				return index
			}
		}
		return -1
	}
	if v.lineage.locations == nil {
		v.lineage.locations = make(map[flowir.Location]int, len(v.nodes))
		for index, current := range v.nodes {
			key := current.Location()
			if _, exists := v.lineage.locations[key]; !exists {
				v.lineage.locations[key] = index
			}
		}
	}
	if index, found := v.lineage.locations[location]; found {
		return index
	}
	return -1
}

func (v runtimeFactLineageVerifier) FormTargetProof(node flowcfg.Node, target string, facts []application.FormFact) *application.FormTargetProof {
	if v.proof == nil {
		return nil
	}
	at := v.formNodeIndex(node.Location())
	if at < 0 {
		return nil
	}
	w, ok := v.formTargetWitness(at, target, facts, nil)
	if !ok {
		return nil
	}
	return pkclaims.IssueFormTargetProof(w)
}

func (v runtimeFactLineageVerifier) formTargetWitness(at int, target string, facts []application.FormFact, batch *formProofBatch) (pkclaims.FormTargetWitness, bool) {
	node := v.nodes[at]
	witness := pkclaims.FormTargetWitness{
		CFG: graph.CFGCertificate{
			Nodes: v.SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node)),
			NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority,
		},
		Profile: v.proof.Profile, Context: v.proof.Context, RequireSourceDeclarations: true,
		Node: at, Target: target, Facts: facts,
	}
	owner := v.proof.Evidence.Owner(model.StatementID(flowcfg.CfgNodeIR(node).Index()))
	state, reached := v.states.Reader(at)
	if !reached {
		return pkclaims.FormTargetWitness{}, false
	}
	for _, fact := range facts {
		if strings.HasPrefix(fact.Name, "$CONTEXT:") {
			for _, function := range v.proof.Evidence.Functions {
				if flowir.StateName(v.proof.NamePolicy, pkpolicy.NameFunctions, function.Name) == owner {
					if record := v.proof.Reader.StatementRef(function.Range.Start); record != nil {
						witness.Header = v.proof.Reader.Text(record.Text)
					}
					break
				}
			}
			continue
		}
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
				continue
			}
		}
		if origin, value, ok := flowstate.LookupWriteOrigin(state, fact.Name); ok {
			if batch != nil && batch.collect(witness.CFG, at, origin.Name, value) {
				witness.Lineages = append(witness.Lineages, pkclaims.RuntimeFactLineageWitness{CFG: witness.CFG, Node: at, Fact: origin.Name, Value: flowcertificate.KernelProofValue(value)})
				continue
			}
			if lineage, valid := v.RuntimeFactLineageWitness(at, origin.Name, value); valid {
				if batch != nil {
					batch.size += len(lineage.Transitions)
				}
				lineage.CFG.NamePolicy = witness.CFG.NamePolicy
				lineage.CFG.FunctionIdentity = witness.CFG.FunctionIdentity
				witness.Lineages = append(witness.Lineages, lineage)
			}
		}
	}
	return witness, true
}

// One batch belongs to one function and one propagation round. Keep the
// transition slices alive only while their witnesses are being checked.
type formProofBatch struct {
	verifier     *runtimeFactLineageVerifier
	pending      []pkclaims.FormTargetWitness
	destinations []**application.FormTargetProof
	paths        map[string]*formFactPath
	predecessors func(int) []uint32
	size         int
	hash         [sha256.Size]byte
	function     string
}

func (b *formProofBatch) add(at int, target string, facts []application.FormFact, dst **application.FormTargetProof) {
	w, ok := b.verifier.formTargetWitness(at, target, facts, b)
	if !ok {
		return
	}
	b.pending = append(b.pending, w)
	b.destinations = append(b.destinations, dst)
	// Bound retained evidence by work, independently of the number of different keys.
	if b.size >= len(b.verifier.nodes) {
		b.flush()
	}
}

func (b *formProofBatch) flush() {
	for _, w := range b.pending {
		for j := range w.Lineages {
			l := &w.Lineages[j]
			if path := b.paths[l.Fact]; path != nil && l.Transitions == nil {
				if len(path.characterWrites) > 0 {
					path.transitions = b.verifier.preserveCharacterWrites(l.Node, l.Fact, l.CFG, path.transitions, nil, path.characterWrites)
					path.characterWrites = nil
				}
				l.Transitions = path.transitions
			}
		}
	}
	for i, proof := range pkclaims.IssueFormTargetProofs(b.pending) {
		*b.destinations[i] = proof
	}
	clear(b.paths)
	b.size = 0
	clear(b.pending)
	clear(b.destinations)
	b.pending = b.pending[:0]
	b.destinations = b.destinations[:0]
}

func (b *formProofBatch) sourceHash(identity string) [sha256.Size]byte {
	v := b.verifier
	if b.function != identity || b.hash == ([sha256.Size]byte{}) {
		b.function = identity
		b.hash = pksummary.FormSourceHash(graph.CFGCertificate{Nodes: v.SourceNodes(), FunctionIdentity: identity, NamePolicy: v.proof.NamePolicy})
	}
	return b.hash
}

func (b *formProofBatch) existing(at int, target string, facts []application.FormFact) *application.FormTargetProof {
	v := b.verifier
	node := v.nodes[at]
	for _, invocation := range v.invocations[node.Location()] {
		if invocation.Target != target {
			continue
		}
		seed := AuthenticatedSummaryFormSeed(node, invocation)
		if seed == nil || !slices.Equal(seed.Proof.Facts, facts) {
			continue
		}
		identity := flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(node))
		if seed.Proof.FunctionIdentity() != identity {
			continue
		}
		if !seed.Proof.Binding().MatchesNode(b.sourceHash(identity), node.Text(), at) {
			continue
		}
		if application.VerifyFormTargetProofInWithProfile(application.FormTargetNamespace(node.Command()), node.Operands(), target, seed.Proof, v.proof.Profile, v.proof.NamePolicy) {
			return seed.Proof
		}
	}
	return nil
}
