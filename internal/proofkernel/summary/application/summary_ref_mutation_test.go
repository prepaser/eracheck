package application

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestRefWitnessRejectsRedeclaredSystemVariable(t *testing.T) {
	source := "#DIM FLAG,3"
	witness := SummaryActualWitness{
		Expression: "F(FLAG)", Site: CallSiteWitness{Source: "CALL F(FLAG)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "FLAG"}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {Source: source, File: "MAIN.ERB", Line: 2, Name: "FLAG", Size: 3, Dimension: 1, Digest: engine.LineageSourceDigest(source)}},
	}
	if VerifySummaryActualWitness(witness, "F", 0) {
		t.Fatal("user declaration overrode a system variable contract")
	}
}

func TestRefWitnessRejectsCallsInSiblingActuals(t *testing.T) {
	source := "#DIM ARR,3"
	witness := SummaryActualWitness{
		Expression: "F(ARR, MUTATE())", Site: CallSiteWitness{Source: "CALL F(ARR, MUTATE())", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "ARR"}, {Kind: CallSiteActualInvalid}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {Source: source, File: "MAIN.ERB", Line: 2, Name: "ARR", Size: 3, Dimension: 1, Digest: engine.LineageSourceDigest(source)}},
	}
	if VerifySummaryActualWitness(witness, "F", 0) {
		t.Fatal("sibling call could invalidate the captured REF facts")
	}
	witness.Expression, witness.Site.Source = "F(ARR, 1 + 2)", "CALL F(ARR, 1 + 2)"
	if !VerifySummaryActualWitness(witness, "F", 0) {
		t.Fatal("pure literal arithmetic actual rejected")
	}
}

func TestRefWitnessRejectsMutatingSiblingActuals(t *testing.T) {
	declaration := "#DIM ARR,3"
	for _, test := range []struct {
		name       string
		expression string
	}{
		{name: "prefix increment", expression: "F(ARR, ++INDEX)"},
		{name: "postfix increment", expression: "F(ARR, INDEX++)"},
		{name: "prefix decrement", expression: "F(ARR, --INDEX)"},
		{name: "postfix decrement", expression: "F(ARR, INDEX--)"},
		{name: "nested mutation", expression: "F(ARR, 1 + (++INDEX))"},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := SummaryActualWitness{
				Expression: test.expression,
				Site: CallSiteWitness{
					Source:  "CALL " + test.expression,
					Command: "CALL",
					Target:  "F",
					Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "ARR"}, {Kind: CallSiteActualInvalid}},
				},
				Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {
					Source: declaration, File: "MAIN.ERB", Line: 2, Name: "ARR", Size: 3, Dimension: 1,
					Digest: engine.LineageSourceDigest(declaration),
				}},
			}
			if VerifySummaryActualWitness(witness, "F", 0) {
				t.Fatalf("mutating sibling actual %q received a REF witness", test.expression)
			}
		})
	}
}

func TestReadOnlyRefActualAllowsPureUnaryAndCompositeExpressions(t *testing.T) {
	for _, source := range []string{"-INDEX", "+INDEX", "!INDEX", "~INDEX", "INDEX + 1", "INDEX ? 1 # 2"} {
		if !callSiteWithExpression(source, policy.NamePolicy{}, policy.SyntaxPolicy{}, readOnlyRefActualExpression) {
			t.Fatalf("pure actual %q was rejected", source)
		}
	}
}

func TestReadOnlyRefCertificateMutations(t *testing.T) {
	bundle := applicationCapability(t, engine.SummaryFunction{
		Name: "F", Header: "@F(INPUT)", Parameters: []string{"INPUT"}, RefParameters: []bool{true},
		Declarations:    []string{"#DIM REF INPUT"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF INPUT:1"}}},
		ClaimExpression: "INPUT:1", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
	})
	fixture := func() (pkexpr.ExprCertificate, SummaryActualWitness) {
		declaration := "#DIM ARR,3"
		fact := pkexpr.Fact{Value: value2.Constant(7), Auth: "assigned-array-element"}
		witness := SummaryActualWitness{
			Expression: "F(ARR)", Site: CallSiteWitness{Source: "CALL F(ARR)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "ARR"}}},
			Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {Source: declaration, File: "MAIN.ERB", Line: 2, Name: "ARR", Size: 3, Dimension: 1, Digest: engine.LineageSourceDigest(declaration)}},
			Facts:        map[string]pkexpr.Fact{"$ARRAY:ARR:1": fact},
		}
		certificate := pkexpr.ExprCertificate{
			Nodes: []pkexpr.ExprNode{{},
				{Kind: pkexpr.ExprFact, Symbol: "ARR", Provenance: pkexpr.MutableFactProvenance},
				{Kind: pkexpr.ExprCall, Symbol: "F", Provenance: pkexpr.SummaryProvenance, Count: 1},
				{Kind: pkexpr.ExprInteger, Value: value2.Constant(1), Provenance: pkexpr.LiteralProvenance},
				{Kind: pkexpr.ExprBinary, Symbol: "+", Left: 3, Right: 2},
			}, Args: []uint32{1}, Root: 4, Source: "1 + F(ARR)",
			Facts: factMap{"$ARRAY:ARR:1": fact}, Summaries: summaryApplicationFacts{"F": bundle},
		}
		bindSummaryApplication(t, &certificate, 2, witness)
		bindTestEvaluation(t, &certificate, "RETURNF 1 + F(ARR)")
		return certificate, witness
	}
	initial, _ := fixture()
	if value, ok := pkexpr.Verify(initial); !ok || value != value2.Constant(8) {
		t.Fatalf("nested REF replay = %+v, %v", value, ok)
	}
	sibling := applicationCapability(t, engine.SummaryFunction{
		Name: "G", Header: "@G", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}},
		ClaimReturn: value2.Constant(1), ClaimPure: true, ClaimMayReturn: true,
	})
	for _, source := range []string{"F(ARR) + G()", "G() + F(ARR)", ""} {
		certificate, _ := fixture()
		certificate.Source = source
		certificate.Nodes[3] = pkexpr.ExprNode{Kind: pkexpr.ExprCall, Symbol: "G", Provenance: pkexpr.SummaryProvenance}
		certificate.Summaries = summaryApplicationFacts{"F": bundle, "G": sibling}
		control := certificate
		control.Source, control.Root = "G()", 3
		if value, ok := pkexpr.Verify(control); !ok || value != value2.Constant(1) {
			t.Fatalf("sibling call was not independently valid: %+v, %v", value, ok)
		}
		if source == "F(ARR) + G()" {
			certificate.Nodes[4].Left, certificate.Nodes[4].Right = 2, 3
		}
		stage, reason := "application", "ref-evaluation-context-unverified"
		if source == "" {
			stage, reason = "source", "ref-evaluation-source-missing"
		}
		_, ok, failure := pkexpr.VerifyWithFailure(certificate)
		if !ok && failure.Stage == "application" && failure.Reason == "mutable-fact-after-stateful-call" {
			continue
		}
		contextReason := failure.Reason == reason || reason == "ref-evaluation-context-unverified" && failure.Reason == "summary-actual-proof-missing"
		if ok || failure.Stage != stage || !contextReason || failure.Node != 2 {
			t.Fatalf("sibling context %q: accepted=%v failure=%+v", source, ok, failure)
		}
	}
	for _, declaration := range []string{"#DIM REF ARR,3", "#DIM CHARADATA ARR,3", "#DIM CONST ARR,3", "#DIMS ARR,3", "#DIM ARR,3,3", "#DIM ARR,1"} {
		t.Run(declaration, func(t *testing.T) {
			certificate, witness := fixture()
			entry := witness.Declarations[0]
			entry.Source, entry.Digest = declaration, engine.LineageSourceDigest(declaration)
			if declaration == "#DIM ARR,1" {
				entry.Size = 1
			}
			witness.Declarations[0] = entry
			reader := certificate.Summaries.(summaryApplicationFacts)
			if _, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
				Certificate: certificate, Summaries: reader,
				Witnesses: map[uint32]SummaryActualWitness{2: witness},
			}, 2, "F", []value2.Value{value2.Unknown()}); ok {
				t.Fatal("unsafe declaration received application evidence")
			}
		})
	}
	for _, mutation := range []string{"actual", "fact-value", "fact-auth", "missing-fact", "wrong-type", "declaration-digest"} {
		t.Run(mutation, func(t *testing.T) {
			certificate, witness := fixture()
			switch mutation {
			case "actual":
				witness.Expression, witness.Site.Source = "F(OTHER)", "CALL F(OTHER)"
				witness.Site.Actuals[0].Name = "OTHER"
			case "fact-value":
				witness.Facts["$ARRAY:ARR:1"] = pkexpr.Fact{Value: value2.Constant(8), Auth: "assigned-array-element"}
			case "fact-auth":
				witness.Facts["$ARRAY:ARR:1"] = pkexpr.Fact{Value: value2.Constant(7), Auth: "stale"}
			case "missing-fact":
				delete(witness.Facts, "$ARRAY:ARR:1")
			case "wrong-type":
				fact := pkexpr.Fact{Value: value2.String("7"), Auth: "assigned-array-element"}
				witness.Facts["$ARRAY:ARR:1"] = fact
				certificate.Facts = factMap{"$ARRAY:ARR:1": fact}
			case "declaration-digest":
				entry := witness.Declarations[0]
				entry.Digest = "stale"
				witness.Declarations[0] = entry
			}
			reader := certificate.Summaries.(summaryApplicationFacts)
			if _, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
				Certificate: certificate, Summaries: reader,
				Witnesses: map[uint32]SummaryActualWitness{2: witness},
			}, 2, "F", []value2.Value{value2.Unknown()}); ok {
				t.Fatal("mutated REF witness received application evidence")
			}
			if mutation == "wrong-type" {
				if _, ok := pkexpr.Verify(certificate); ok {
					t.Fatal("stale REF application evidence accepted a changed fact type")
				}
			}
		})
	}
}
