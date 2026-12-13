package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func literalDependencyCapability(t *testing.T, name string, value int) *SummaryCapability {
	t.Helper()
	verified := VerifySummaryClaims([]SummaryFunction{{Name: name, Header: "@" + name, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 7"}}}, ClaimMayReturn: true, ClaimReturn: Constant(value), ClaimPure: true, RequestCapability: true}}, nil)[name]
	if !verified.Capability.Valid() {
		t.Fatalf("literal capability = %#v", verified)
	}
	return verified.Capability
}

func TestSummaryCapabilityCertifiesLiteralReturnByNameAndValue(t *testing.T) {
	capability := literalDependencyCapability(t, "F", 7)
	if !capability.CertifiesLiteralReturn("F", Constant(7)) {
		t.Fatal("source-bound literal return was rejected")
	}
	for _, test := range []struct {
		name  string
		value value2.Value
	}{{"G", Constant(7)}, {"F", Constant(8)}} {
		if capability.CertifiesLiteralReturn(test.name, test.value) {
			t.Fatalf("mismatched literal return accepted: %#v", test)
		}
	}
}

func TestSummaryCapabilityCertifiesLiteralReturnRejectsSourceMutation(t *testing.T) {
	capability := literalDependencyCapability(t, "F", 7)
	capability.sourceHash[0] ^= 1
	if capability.CertifiesLiteralReturn("F", Constant(7)) {
		t.Fatal("mutated source-bound literal return accepted")
	}
}

func TestSummaryCapabilityExposesCertifiedDependencyShape(t *testing.T) {
	function := SummaryFunction{Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G:1 + ARG"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(G:1)+(ARG)", ClaimDependencies: []uint64{1}, ClaimGlobalElementDependencies: []string{"$ARRAY:G:1"}, ClaimPure: true, RequestCapability: true, GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G,2")}}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	capability := verification.Capability
	if verification.Fields&SummaryDependencies == 0 || !capability.CertifiesSummaryExpression("VALUE") || !capability.CertifiesFormalDependency(0) || !capability.CertifiesGlobalElementDependency("$ARRAY:G:1") || capability.CertifiesGlobalElementDependency("$ARRAY:G:0") {
		t.Fatalf("dependency capability = %#v fields=%#x", capability, verification.Fields)
	}
}

func TestSummaryCapabilityDoesNotExposeUncertifiedDependencyClaim(t *testing.T) {
	function := SummaryFunction{Name: "VALUE", Header: "@VALUE(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF G + ARG"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(G)+(ARG)", ClaimDependencies: []uint64{1}, ClaimGlobalDependencies: []string{"OTHER"}, ClaimPure: true, RequestCapability: true, GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration(globalERHOne, "#DIM G")}}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	if verification.Fields&SummaryDependencies != 0 || verification.Capability.CertifiesGlobalDependency("G") {
		t.Fatalf("uncertified dependency capability = %#v fields=%#x", verification.Capability, verification.Fields)
	}
}

func TestSummaryCallDependenciesBindsMultipleTypedActuals(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(LEFT,RIGHT)", Parameters: []string{"LEFT", "RIGHT"}, RefParameters: []bool{false, false}, Declarations: []string{"#DIM LEFT", "#DIM RIGHT"}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF LEFT + RIGHT"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(LEFT)+(RIGHT)", ClaimDependencies: []uint64{3}, ClaimPure: true, RequestCapability: true}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name]
	if !verification.Capability.Valid() {
		t.Fatalf("missing multi-formal capability: %#v", verification)
	}
	facts, ok := SummaryCallDependencies("IF F(VALUE, TABLE:1) == 0", verification.Capability, verification.Capability.SourceRevision())
	if !ok || !sameStringList(facts, []string{"$ARRAY:TABLE:1", "VALUE"}) {
		t.Fatalf("typed actual facts = %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesUsesCapabilitySyntaxPolicy(t *testing.T) {
	syntax := policy.SyntaxPolicy{AllowFullWidthSpace: false, CommandCaseSensitive: true, Configured: true}
	function := SummaryFunction{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, SyntaxPolicy: syntax, CFG: graph.CFGCertificate{SyntaxPolicy: syntax, Nodes: []graph.Node{{Source: "RETURNF ARG"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.Valid() {
		t.Fatal("syntax-bound capability missing")
	}
	revision := capability.SourceRevision()
	if facts, ok := SummaryCallDependencies("IF F(VALUE) == 0", capability, revision); !ok || !sameStringList(facts, []string{"VALUE"}) {
		t.Fatalf("syntax-bound command rejected: %#v, %v", facts, ok)
	}
	if facts, ok := SummaryCallDependencies("if F(VALUE) == 0", capability, revision); ok || facts != nil {
		t.Fatalf("case-mismatched command accepted: %#v, %v", facts, ok)
	}
}

func TestSummaryRefActualFactsUsesCapabilitySyntaxPolicy(t *testing.T) {
	syntax := policy.SyntaxPolicy{AllowFullWidthSpace: false, Configured: true}
	function := SummaryFunction{Name: "F", Header: "@F(INPUT)", Parameters: []string{"INPUT"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF INPUT"}, SyntaxPolicy: syntax, CFG: graph.CFGCertificate{SyntaxPolicy: syntax, Nodes: []graph.Node{{Source: "RETURNF INPUT"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "INPUT", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.Valid() {
		t.Fatal("syntax-bound REF capability missing")
	}
	call := SummaryCallCapability{Capability: capability, Revision: capability.SourceRevision()}
	if facts, ok := call.RefActualFacts("F(VALUE)", 0); !ok || len(facts) == 0 {
		t.Fatalf("syntax-bound REF facts rejected: %#v, %v", facts, ok)
	}
	if facts, ok := call.RefActualFacts("F(VALUE　)", 0); ok || facts != nil {
		t.Fatalf("full-width syntax bypassed capability policy: %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesRejectsUnsafeSourceAndRevision(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG"}}}, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if !capability.Valid() {
		t.Fatal("missing formal capability")
	}
	stale := capability.SourceRevision()
	stale.Identity = "function:OTHER"
	for _, test := range []struct {
		name, source string
		revision     proofsource.Revision
	}{{"wrong target", "IF OTHER(VALUE)", capability.SourceRevision()}, {"dynamic array", "IF F(VALUES:INDEX)", capability.SourceRevision()}, {"nested call", "IF F(OTHER(VALUE))", capability.SourceRevision()}, {"malformed", "IF F(VALUE", capability.SourceRevision()}, {"wrong revision", "IF F(VALUE)", stale}, {"wrong arity", "IF F(VALUE, OTHER)", capability.SourceRevision()}} {
		t.Run(test.name, func(t *testing.T) {
			if facts, ok := SummaryCallDependencies(test.source, capability, test.revision); ok || facts != nil {
				t.Fatalf("unsafe source accepted: %#v, %v", facts, ok)
			}
		})
	}
}

func TestSummaryCallDependenciesAcceptsTrailingSourceConstantDefault(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG, EXTRA = 3)", Parameters: []string{"ARG", "EXTRA"}, RefParameters: []bool{false, false}, ParameterDefaults: []string{"", "3"}, ParameterOptional: []bool{true, true}, CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if !verified.Capability.Valid() {
		t.Fatalf("default capability invalid: fields=%#x calls=%v", verified.Fields, verified.CallClaims)
	}
	if facts, ok := SummaryCallDependencies("IF F(VALUE) == 0", verified.Capability, verified.Capability.SourceRevision()); !ok || !sameStringList(facts, []string{"VALUE"}) {
		t.Fatalf("default call facts = %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesRejectsUnsafeOmittedDefault(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG, EXTRA = VALUE)", Parameters: []string{"ARG", "EXTRA"}, RefParameters: []bool{false, false}, ParameterDefaults: []string{"", "VALUE"}, ParameterOptional: []bool{true, true}, CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if facts, ok := SummaryCallDependencies("IF F(VALUE) == 0", verified.Capability, verified.Capability.SourceRevision()); ok || facts != nil {
		t.Fatalf("unsafe default accepted: %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesRejectsOmittedREFActual(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG, USER_REF)", ReturnDirective: "#FUNCTION", Parameters: []string{"ARG", "USER_REF"}, RefParameters: []bool{false, true}, Declarations: []string{"#DIM REF USER_REF,0"}, CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if !verified.Capability.Valid() {
		t.Fatalf("REF capability invalid: fields=%#x", verified.Fields)
	}
	revision := verified.Capability.SourceRevision()
	if facts, ok := SummaryCallDependencies("IF F(VALUE, TABLE) == 0", verified.Capability, revision); !ok || !sameStringList(facts, []string{"VALUE"}) {
		t.Fatalf("supplied REF actual rejected: %#v, %v", facts, ok)
	}
	if facts, ok := SummaryCallDependencies("IF F(VALUE) == 0", verified.Capability, revision); ok || facts != nil {
		t.Fatalf("omitted REF actual accepted: %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesWithCapabilityRevisionsEmitsDynamicIndexWitness(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	facts, ok := SummaryCallDependenciesWithCapabilityRevisions("IF F(TABLE:INDEX) == 0", verified.Capability, verified.Capability.SourceRevision(), nil)
	if !ok || !sameStringList(facts, []string{"$ARRAY:TABLE:$INDEX:INDEX", "INDEX"}) {
		t.Fatalf("dynamic index witness = %#v, %v", facts, ok)
	}
}

func TestSummaryCallDependenciesWithCapabilityRevisionsEmitsCompoundIndexWitness(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false}, CFG: proofCFG("RETURNF ARG"), ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "ARG", ClaimDependencies: []uint64{1}, ClaimPure: true, RequestCapability: true}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	facts, ok := SummaryCallDependenciesWithCapabilityRevisions("IF F(TABLE:(INDEX+2)) == 0", verified.Capability, verified.Capability.SourceRevision(), nil)
	if !ok || !sameStringList(facts, []string{"$ARRAY:TABLE:$INDEXEXPR:62313a2b3b286e353a494e4445583b2c69323b29", "INDEX"}) {
		t.Fatalf("compound index witness = %#v, %v", facts, ok)
	}
}

func proofCFG(source string) graph.CFGCertificate {
	return graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}}
}
