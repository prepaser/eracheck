package claims

import (
	"crypto/sha256"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type FormTargetWitness struct {
	CFG                       CFGCertificate
	Node                      int
	Target                    string
	Profile                   EngineProfile
	Facts                     []FormFact
	Lineages                  []RuntimeFactLineageWitness
	Summaries                 map[string]SummaryCallCapability
	Header                    string
	Constants                 []MutationDeclaration
	Context                   *graph.Context
	RequireSourceDeclarations bool
	ConstAuthorities          []proofsource.ConstDeclarationAuthority
}

func IssueFormTargetProof(w FormTargetWitness) *FormTargetProof {
	return issueFormTargetProof(w, formSourceHash(w.CFG), nil)
}

// IssueFormTargetProofs amortizes source and lineage checks within one CFG.
// Each proof still binds its own statement, target and operand values.
func IssueFormTargetProofs(witnesses []FormTargetWitness) []*FormTargetProof {
	if len(witnesses) == 0 {
		return nil
	}
	cfg := witnesses[0].CFG
	identity := formSourceHash(cfg)
	var inputs []RuntimeFactLineageWitness
	for _, w := range witnesses {
		inputs = append(inputs, w.Lineages...)
	}
	verified := lineage.VerifyRuntimeFactLineages(inputs)
	proofs := make([]*FormTargetProof, len(witnesses))
	for i, w := range witnesses {
		if sameFormSource(cfg, w.CFG) {
			proofs[i] = issueFormTargetProof(w, identity, verified[:len(w.Lineages)])
		} else {
			proofs[i] = IssueFormTargetProof(w)
		}
		verified = verified[len(w.Lineages):]
	}
	return proofs
}

func sameFormSource(a, b CFGCertificate) bool {
	return len(a.Nodes) > 0 && len(a.Nodes) == len(b.Nodes) && &a.Nodes[0] == &b.Nodes[0] &&
		a.FunctionIdentity == b.FunctionIdentity && a.NamePolicy == b.NamePolicy
}

func issueFormTargetProof(w FormTargetWitness, identity [sha256.Size]byte, verified []bool) *FormTargetProof {
	if w.Node < 0 || w.Node >= len(w.CFG.Nodes) || !w.CFG.NamePolicy.ForSourceNamesKnown() || !validEngineProfile(w.Profile) {
		return nil
	}
	for _, fact := range w.Facts {
		if !authenticateFormFact(w, fact, identity, verified) {
			return nil
		}
	}
	return sealFormTarget(w, identity)
}

func sealFormTarget(w FormTargetWitness, identity [sha256.Size]byte) *FormTargetProof {
	command, source := cfg.CommandWithPolicy(w.CFG.Nodes[w.Node].Source, w.CFG.SyntaxPolicy)
	if !cfg.FormTargetCommand(command) {
		return nil
	}
	namespace := application.FormTargetNamespace(command)
	factsDigest, ok := application.FormTargetFactsDigest(w.Facts, w.CFG.NamePolicy)
	if !ok {
		return nil
	}
	authorization, ok := evidence.IssueFormTargetAuthorization(evidence.FormTargetAuthorizationInput{
		SourceSHA256: hexDigest(identity), Node: w.Node, FunctionID: w.CFG.FunctionIdentity,
		Namespace: uint8(namespace), Profile: uint8(w.Profile), FactsSHA256: factsDigest,
		SummariesSHA256: application.FormTargetSummaryDigest(w.Summaries),
	})
	if !ok {
		return nil
	}
	proof, ok := application.IssueAuthorizedFormTargetProof(application.AuthorizedFormTargetInput{
		Namespace: namespace, Source: source, BoundSource: w.CFG.Nodes[w.Node].Source,
		Target: w.Target, Profile: w.Profile, Node: w.Node, FunctionID: w.CFG.FunctionIdentity,
		SourceSHA256: hexDigest(identity), Policy: w.CFG.NamePolicy, Facts: w.Facts,
		Summaries: w.Summaries, Authorization: authorization,
	})
	if !ok {
		return nil
	}
	return proof
}

func authenticateFormFact(w FormTargetWitness, fact FormFact, identity [sha256.Size]byte, verified []bool) bool {
	if authenticateFormProfileFact(w, fact) || authenticateFormBuiltinFact(w, fact) {
		return true
	}
	if name, ok := strings.CutPrefix(fact.Name, "$FUNC:"); ok {
		bundle, ok := w.Summaries[name]
		state, stateOK := bundle.StateSnapshot()
		value, valueOK := bundle.ReturnValue()
		return ok && bundle.ValidRevision() && bundle.Name() == name && bundle.ValidForProfile(w.Profile) &&
			stateOK && valueOK && state.Pure && value == fact.Value &&
			state.Fields&engine.SummaryReturnValue|state.Fields&engine.SummaryPurity == engine.SummaryReturnValue|engine.SummaryPurity
	}
	if strings.HasPrefix(fact.Name, "$CONTEXT:") {
		if w.CFG.FunctionIdentity == "" || !strings.HasSuffix(w.CFG.FunctionIdentity, ":"+w.Header) {
			return false
		}
		spelling := w.CFG.NamePolicy.Effective()
		spelling.Functions = NameMatchExact
		name := cfg.NameWithPolicy(strings.TrimPrefix(strings.TrimSpace(w.Header), "@"), spelling, NameFunctions)
		return strings.HasPrefix(strings.TrimSpace(w.Header), "@") && name != "" &&
			(fact.Name == "$CONTEXT:FUNCTION" || fact.Name == "$CONTEXT:FUNCTION_VARIABLE") && fact.Value == String(name)
	}
	if w.RequireSourceDeclarations {
		if authenticateFormDeclarationFact(w, fact) {
			return true
		}
	} else if authenticateFormConstant(w, fact) {
		return true
	}
	for i, lineageWitness := range w.Lineages {
		if lineageWitness.Node == w.Node && (lineageWitness.Fact == fact.Name || authenticateFormAlias(w, fact, lineageWitness)) && lineageWitness.Value == fact.Value &&
			(sameFormSource(w.CFG, lineageWitness.CFG) || formSourceHash(lineageWitness.CFG) == identity) &&
			runtimeFactLineagePolicyCompatible(lineageWitness, w.CFG.NamePolicy) &&
			(verified != nil && verified[i] || verified == nil && lineage.VerifyRuntimeFactLineage(lineageWitness)) {
			return true
		}
	}
	return false
}

func authenticateFormAlias(w FormTargetWitness, fact FormFact, origin RuntimeFactLineageWitness) bool {
	if !fact.Present || w.CFG.Authority == nil || w.CFG.Authority != origin.CFG.Authority ||
		!w.CFG.Authority.Valid() || w.Profile != w.CFG.Profile ||
		w.CFG.Authority.Profile() != w.CFG.Profile || !w.CFG.Authority.SyntaxMatches(w.CFG.SyntaxPolicy) ||
		w.CFG.Authority.PolicyRevision() != w.CFG.NamePolicy.Revision() {
		return false
	}
	return w.CFG.Authority.OrdinaryZeroAlias(w.CFG.FunctionIdentity, fact.Name, origin.Fact)
}

func authenticateFormProfileFact(w FormTargetWitness, fact FormFact) bool {
	if !fact.Present || fact.Value != Constant(1) {
		return false
	}
	var expected string
	switch w.Profile {
	case EngineEmueraEM:
		expected = "$PROFILE:EMUERA-EM"
	case EngineEmuera1824:
		expected = "$PROFILE:EMUERA-1824"
	default:
		return false
	}
	return fact.Name == expected
}

func authenticateFormBuiltinFact(w FormTargetWitness, fact FormFact) bool {
	if fact.Present || w.CFG.Authority == nil {
		return false
	}
	var prefix string
	switch {
	case strings.HasPrefix(fact.Name, "$DISABLED:"):
		prefix = "$DISABLED:"
	case strings.HasPrefix(fact.Name, "$FUNC:"):
		prefix = "$FUNC:"
	case strings.HasPrefix(fact.Name, "$PUREFUNC:"):
		prefix = "$PUREFUNC:"
	case strings.HasPrefix(fact.Name, "$SUMMARY:"):
		prefix = "$SUMMARY:"
	default:
		return false
	}
	name := strings.TrimPrefix(fact.Name, prefix)
	if name == "" || len(contracts.LookupVerifierContracts(name, contracts.VerifierMethodKind)) == 0 {
		return false
	}
	available, known := w.CFG.Authority.ResolveFor(w.CFG.NamePolicy, name, w.CFG.SyntaxPolicy.Effective())
	return known && !available && !w.CFG.Authority.Catalog().BuiltinOverridden(name)
}

func runtimeFactLineagePolicyCompatible(w RuntimeFactLineageWitness, policy NamePolicy) bool {
	return w.CFG.NamePolicy.Revision() == policy.Revision()
}

func authenticateFormDeclarationFact(w FormTargetWitness, fact FormFact) bool {
	if w.Context == nil {
		return false
	}
	catalog := w.Context.SourceCatalog()
	if catalog == nil {
		return false
	}
	for _, authority := range w.ConstAuthorities {
		if authority.ValidFor(catalog, fact.Name, fact.Value) {
			return true
		}
	}
	return false
}

func authenticateFormConstant(w FormTargetWitness, fact FormFact) bool {
	count := 0
	valid := false
	for _, declaration := range w.Constants {
		if !w.CFG.NamePolicy.Equal(NameVariables, declaration.Name, fact.Name) {
			continue
		}
		count++
		left, right, found := strings.Cut(strings.TrimSpace(declaration.Source), "=")
		command, rest := cfg.CommandWithPolicy(left, w.CFG.SyntaxPolicy)
		fields := strings.Fields(rest)
		if !found || (command != "#DIM" && command != "#DIMS") || len(fields) != 2 || key(fields[0]) != "CONST" ||
			!w.CFG.NamePolicy.Equal(NameVariables, fields[1], fact.Name) {
			continue
		}
		value, known := formLiteralValue(right, w.CFG.NamePolicy, w.CFG.SyntaxPolicy)
		valid = known && value == fact.Value && (command == "#DIMS") == (value.Kind == StringValue)
	}
	return count == 1 && valid
}

func formLiteralValue(source string, names NamePolicy, syntaxPolicy SyntaxPolicy) (Value, bool) {
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, source, names, syntaxPolicy)
	if !ok {
		return Value{}, false
	}
	value, state := syntax.EvaluateConstant(expression, nil, names)
	return value, state == syntax.ConstantKnown && (value.Constant() || value.Kind == StringValue)
}

func formSourceHash(certificate CFGCertificate) [sha256.Size]byte {
	return engine.FormSourceHash(certificate)
}

func hexDigest(value [sha256.Size]byte) string {
	const hex = "0123456789abcdef"
	result := make([]byte, len(value)*2)
	for index, byteValue := range value {
		result[index*2] = hex[byteValue>>4]
		result[index*2+1] = hex[byteValue&15]
	}
	return string(result)
}

func validEngineProfile(profile EngineProfile) bool {
	return profile == EngineCommon || profile == EngineEmueraEM || profile == EngineEmuera1824
}
