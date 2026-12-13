package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func issueSummaryFormProof(t *testing.T, source, target string, facts []FormFact, policies ...NamePolicy) *FormTargetProof {
	t.Helper()
	return issueConstantFormProof(t, "CALLFORM", source, target, facts, policies...)
}

func TestVerifyCallSite(t *testing.T) {
	form := issueSummaryFormProof(t, "%TARGET%(VALUES:1)", "SET", []FormFact{{
		Name: "TARGET", Value: String("SET"), Auth: "test", Present: true,
	}})
	if form == nil {
		t.Fatal("source-authorized FORM proof was not issued")
	}
	for _, test := range []struct {
		name string
		w    application.CallSiteWitness
		want bool
	}{
		{
			name: "static exact actuals",
			w: application.CallSiteWitness{Source: "CALL SET(X, VALUES:1)", Command: "CALL", Target: "SET", Actuals: []application.CallSiteActual{
				{Kind: application.CallSiteActualName, Name: "X"},
				{Kind: application.CallSiteActualElement, Name: "VALUES", Suffix: ":1", Exact: true},
			}}, want: true,
		},
		{
			name: "FORM exact actual",
			w: application.CallSiteWitness{Source: "CALLFORM %TARGET%(VALUES:1)", Command: "CALLFORM", Target: "SET", Form: form, Actuals: []application.CallSiteActual{
				{Kind: application.CallSiteActualElement, Name: "VALUES", Suffix: ":1", Exact: true},
			}}, want: true,
		},
		{
			name: "dynamic element remains non exact",
			w: application.CallSiteWitness{Source: "CALL SET(VALUES:INDEX)", Command: "CALL", Target: "SET", Actuals: []application.CallSiteActual{
				{Kind: application.CallSiteActualElement, Name: "VALUES"},
			}}, want: true,
		},
		{
			name: "forged target",
			w:    application.CallSiteWitness{Source: "CALL SET(X)", Command: "CALL", Target: "OTHER", Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualName, Name: "X"}}},
		},
		{
			name: "forged actual suffix",
			w:    application.CallSiteWitness{Source: "CALL SET(VALUES:1)", Command: "CALL", Target: "SET", Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualElement, Name: "VALUES", Suffix: ":2", Exact: true}}},
		},
		{
			name: "forged FORM proof",
			w:    application.CallSiteWitness{Source: "CALLFORM %TARGET%(VALUES:1)", Command: "CALLFORM", Target: "OTHER", Form: issueSummaryFormProof(t, "%TARGET%(VALUES:1)", "SET", []FormFact{{Name: "TARGET", Value: String("SET"), Auth: "test", Present: true}}), Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualElement, Name: "VALUES", Suffix: ":1", Exact: true}}},
		},
		{
			name: "wrong optional flag",
			w:    application.CallSiteWitness{Source: "TRYCALL SET(X)", Command: "TRYCALL", Target: "SET", Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualName, Name: "X"}}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := application.VerifyCallSite(test.w); got != test.want {
				t.Fatalf("VerifyCallSite() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCallSiteUsesFullWidthWhitespacePolicy(t *testing.T) {
	for _, test := range []struct {
		source  string
		actuals []application.CallSiteActual
		want    bool
	}{
		{source: "CALL SET", want: true},
		{source: "　CALL SET"},
		{source: "CALL SET(　)"},
		{source: `CALL SET("　")`, actuals: []application.CallSiteActual{{Kind: application.CallSiteActualInvalid}}, want: true},
	} {
		w := application.CallSiteWitness{Source: test.source, Command: "CALL", Target: "SET", Actuals: test.actuals,
			SyntaxPolicy: SyntaxPolicy{Configured: true, AllowFullWidthSpace: false}}
		if got := application.VerifyCallSite(w); got != test.want {
			t.Errorf("%q: verified=%t, want %t", test.source, got, test.want)
		}
	}
}

func TestVerifyCallSiteRejectsUnboundFunctionOwner(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	witness := application.CallSiteWitness{
		Source: "CALL SET,ARG@MAIN", Command: "CALL", Target: "SET",
		FunctionIdentity: "fixture.ERB:1:@MAIN(ARG:1)", FunctionOwner: "OTHER", NamePolicy: policy,
		Actuals: []application.CallSiteActual{{Kind: application.CallSiteActualName, Name: "ARG@MAIN"}},
	}
	baseline := witness
	baseline.FunctionOwner = "MAIN"
	if !application.VerifyCallSite(baseline) {
		t.Fatal("matching function owner was rejected")
	}
	if application.VerifyCallSite(witness) {
		t.Fatal("accepted function owner unrelated to source identity")
	}
}

func TestVerifyCallSitePreservesNamespacePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	for _, test := range []struct {
		source, actual string
		mode           NameMatch
		want           bool
	}{
		{"foo", "foo", NameMatchExact, true},
		{"foo", "FOO", NameMatchExact, false},
		{"foo", "FOO", NameMatchFold, true},
		{"ARG@Other", "ARG@Other", NameMatchFold, true},
		{"ARG@Other", "ARG@OTHER", NameMatchFold, false},
	} {
		policy.Variables = test.mode
		witness := application.CallSiteWitness{
			Source: "CALL SET(" + test.source + ")", Command: "CALL", Target: "SET", NamePolicy: policy,
			Statement: "RESULT=SET(" + test.source + ")",
			Actuals:   []application.CallSiteActual{{Kind: application.CallSiteActualName, Name: test.actual}},
		}
		if got := application.VerifyCallSite(witness); got != test.want {
			t.Errorf("%s -> %s (%d): valid=%t, want %t", test.source, test.actual, test.mode, got, test.want)
		}
	}
}

func TestVerifyRawFormattedCallSite(t *testing.T) {
	texts := []string{
		"@MAIN", "#DIMS USER_S", "USER_S = {USER_F()}",
		"USER_S = {0?USER_F()#0}", "USER_S = {1}{USER_F()}", `USER_S = \@0?{USER_F()}#safe\@`,
		"USER_S = {USER_TEXT()}", "USER_S = {USER_ARG()}", "RETURN",
		"@USER_F()", "#FUNCTION", "RETURNF 1",
		"@USER_TEXT()", "#FUNCTIONS", `RETURNF "text"`,
		"@USER_ARG(ARG)", "#FUNCTION", "RETURNF ARG",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	policy := declarationCatalogPolicy()
	catalog := proofsource.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}, policy)
	context := graph.NewContext(catalog)
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("function source unavailable")
	}
	witness := application.CallSiteWitness{
		Source: "CALL USER_F()", Statement: "USER_S = {USER_F()}", Command: "CALL", Target: "USER_F",
		FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN",
		Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: authority.SyntaxPolicy(),
	}
	for _, line := range function.SourceLines {
		if line.Source == witness.Statement {
			witness.StatementID = line.ID
			break
		}
	}
	if !application.VerifyCallSite(witness) {
		t.Fatal("source-bound raw call was rejected")
	}
	otherSite := witness
	otherSite.StatementID = 2
	if application.VerifyCallSite(otherSite) {
		t.Fatal("accepted a different source occurrence")
	}
	for _, statement := range []string{"USER_S = {0?USER_F()#0}", "USER_S = {1}{USER_F()}", `USER_S = \@0?{USER_F()}#safe\@`, "OTHER = {USER_F()}"} {
		current := witness
		current.Statement = statement
		if application.VerifyCallSite(current) {
			t.Fatalf("accepted %q", statement)
		}
	}
	for _, target := range []string{"USER_TEXT", "USER_ARG"} {
		current := witness
		current.Source = "CALL " + target + "()"
		current.Target = target
		current.Statement = "USER_S = {" + target + "()}"
		if application.VerifyCallSite(current) {
			t.Fatalf("accepted %q", current.Statement)
		}
	}
	authority.Context().Release()
	if application.VerifyCallSite(witness) {
		t.Fatal("released source authority was accepted")
	}
}

func TestVerifyRawFormattedCallSiteInRepeatedEvents(t *testing.T) {
	texts := []string{
		"@EVENTCOMEND", "#DIMS USER_S", "USER_S = {USER_F()}", "RETURN",
		"@EVENTCOMEND", "#DIMS USER_S", "USER_S = {USER_F()}", "RETURN",
		"@USER_F()", "#FUNCTION", "RETURNF 1",
	}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	policy := declarationCatalogPolicy()
	catalog := proofsource.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}, policy)
	context := graph.NewContext(catalog)
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	for _, test := range []struct {
		identity  string
		id, other uint64
	}{
		{"MAIN.ERB:1:@EVENTCOMEND", 3, 7},
		{"MAIN.ERB:5:@EVENTCOMEND", 7, 3},
	} {
		witness := application.CallSiteWitness{
			Source: "CALL USER_F()", Statement: "USER_S = {USER_F()}", Command: "CALL", Target: "USER_F",
			StatementID: test.id, FunctionIdentity: test.identity, FunctionOwner: "EVENTCOMEND",
			Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: authority.SyntaxPolicy(),
		}
		if !application.VerifyCallSite(witness) {
			t.Fatalf("event occurrence %s was rejected", test.identity)
		}
		witness.StatementID = test.other
		if application.VerifyCallSite(witness) {
			t.Fatalf("accepted a different event occurrence for %s", test.identity)
		}
	}
}

func TestVerifyRawFormattedCallSiteTracksLiveSource(t *testing.T) {
	texts := []string{"@MAIN", "#DIMS USER_S", "USER_S = {USER_F()}", "RETURN", "@USER_F()", "#FUNCTION", "RETURNF 1"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	policy := declarationCatalogPolicy()
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}, policy)
	if catalog.HasPrivateSnapshot() {
		t.Fatal("live reader unexpectedly uses a private snapshot")
	}
	context := graph.NewContext(catalog)
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("function source unavailable")
	}
	witness := application.CallSiteWitness{
		Source: "CALL USER_F()", Statement: "USER_S = {USER_F()}", Command: "CALL", Target: "USER_F",
		StatementID: 3, FunctionIdentity: function.CFG.FunctionIdentity, FunctionOwner: "MAIN",
		Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: authority.SyntaxPolicy(),
	}
	if !application.VerifyCallSite(witness) {
		t.Fatal("current source was rejected")
	}
	lines[2].Text = "USER_S = safe"
	if application.VerifyCallSite(witness) {
		t.Fatal("changed live source was accepted")
	}
}
