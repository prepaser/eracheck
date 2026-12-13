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
	if w.Node < 0 || w.Node >= len(w.CFG.Nodes) || !w.CFG.NamePolicy.ForSourceNamesKnown() || !validEngineProfile(w.Profile) {
		return nil
	}
	command, source := cfg.CommandWithPolicy(w.CFG.Nodes[w.Node].Source, w.CFG.SyntaxPolicy)
	if !cfg.FormTargetCommand(command) {
		return nil
	}
	namespace := application.FormTargetNamespace(command)
	identity := formSourceHash(w.CFG)
	for _, fact := range w.Facts {
		if !authenticateFormFact(w, fact, identity) {
			return nil
		}
	}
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

func authenticateFormFact(w FormTargetWitness, fact FormFact, identity [sha256.Size]byte) bool {
	if authenticateFormProfileFact(w, fact) || authenticateFormBuiltinFact(w, fact) {
		return true
	}
	if strings.HasPrefix(fact.Name, "$FUNC:") {
		name := strings.TrimPrefix(fact.Name, "$FUNC:")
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
	for _, lineageWitness := range w.Lineages {
		if lineageWitness.Node == w.Node && lineageWitness.Fact == fact.Name && lineageWitness.Value == fact.Value &&
			formSourceHash(lineageWitness.CFG) == identity &&
			runtimeFactLineagePolicyCompatible(lineageWitness, w.CFG.NamePolicy) && lineage.VerifyRuntimeFactLineage(lineageWitness) {
			return true
		}
	}
	return false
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
	return known && !available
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
