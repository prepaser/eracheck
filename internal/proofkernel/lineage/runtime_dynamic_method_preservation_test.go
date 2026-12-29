package lineage

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func dynamicMethodAuthority(t *testing.T, policy NamePolicy, texts []string, globals []proofsource.Line, names ...string) (*CFGAuthority, map[string]SummaryVerification) {
	t.Helper()
	lines := make([]proofsource.Line, len(texts))
	for i, source := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: source, Active: true}
	}
	files := [][]proofsource.Line{lines}
	paths := []string{"MAIN.ERB"}
	if globals != nil {
		files = append(files, globals)
		paths = append(paths, "GLOBALS.ERH")
	}
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: paths, files: files}, policy)
	if catalog == nil {
		t.Fatal("catalog missing")
	}
	t.Cleanup(catalog.Release)
	base := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	functions := make([]SummaryFunction, 0, len(names))
	for _, name := range names {
		function, _, ok := engine.CurrentCallee(base, name)
		if !ok {
			t.Fatalf("source function %q missing", name)
		}
		function.RefParameters = make([]bool, len(function.Parameters))
		function.ParameterDefaults = make([]string, len(function.Parameters))
		function.ParameterOptional = make([]bool, len(function.Parameters))
		for index := range function.ParameterOptional {
			function.ParameterOptional[index] = true
		}
		function.ClaimPure, function.ClaimMayReturn, function.RequestCapability = true, true, true
		function.ClaimEffects = summaryEffectEngine
		functions = append(functions, function)
	}
	claims := VerifySummaryClaims(functions, nil)
	summaries := make(map[string]SummaryCallCapability, len(names))
	for _, name := range names {
		claim := claims[name]
		if claim.Capability == nil || !claim.Preservation.Valid() {
			t.Fatalf("source token missing for %q: fields=%v", name, claim.Fields)
		}
		summaries[name] = SummaryCallCapability{Capability: claim.Capability, Revision: claim.Preservation.SourceRevision()}
	}
	return engine.NewCFGAuthority(graph.NewContext(catalog), summaries, EngineEmueraEM), claims
}

func sourceFixture(t *testing.T, policy NamePolicy, lines []string) (*CFGAuthority, proofsource.FunctionShadowAuthority, SummaryFunction) {
	t.Helper()
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	shadow, ok := authority.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing shadow authority")
	}
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	return authority, shadow, function
}

func dynamicMethodSite(t *testing.T, authority *CFGAuthority, policy NamePolicy, expression string) RuntimeFactCallPreserveWitness {
	t.Helper()
	actuals, ok := parseCallSiteActualsWithPolicy(", "+expression, policy)
	if !ok {
		t.Fatalf("actuals rejected: %s", expression)
	}
	site := CallSiteWitness{Source: "CALLF SAFE, " + expression, Command: "CALLF", Target: "SAFE", Actuals: actuals,
		Authority: authority, Profile: EngineEmueraEM, NamePolicy: policy}
	site.BindProfile()
	return RuntimeFactCallPreserveWitness{Site: site, Fact: "USER_VALUE"}
}

func TestDynamicMethodUsesSourceOnlyUserResolution(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	texts := []string{
		"@SAFE(USER_ARG)", "#DIM USER_ARG", "#FUNCTION", "RETURNF USER_ARG",
		"@abs(ARG)", "#FUNCTION", "USER_VALUE = 1", "RETURNF 0",
		"@MAIN", "#DIM USER_RESULT", "RETURN",
	}
	authority, claims := dynamicMethodAuthority(t, policy, texts, []proofsource.Line{{ID: 100, Line: 1, EndLine: 1, Text: "#DIM GLOBAL USER_VALUE", Active: true}}, "SAFE")
	witness := dynamicMethodSite(t, authority, policy, `GETMETH("abs", 0, 1)`)
	witness.Token = claims["SAFE"].Preservation
	witness.Revision = witness.Token.SourceRevision()
	if VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("exact-case user method was folded into builtin ABS")
	}

	witness = dynamicMethodSite(t, authority, policy, `GETMETH("ABS", 0, 1)`)
	witness.Token = claims["SAFE"].Preservation
	witness.Revision = witness.Token.SourceRevision()
	if !VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("known missing user method rejected its pure fallback")
	}
}

func TestDynamicMethodEvaluatesOnlyTheSelectedFallback(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	texts := []string{
		"@SAFE(USER_ARG)", "#DIM USER_ARG", "#FUNCTION", "RETURNF USER_ARG",
		"@PURE(ARG)", "#DIM ARG", "#FUNCTION", "RETURNF ARG",
		"@STRING(ARGS)", "#DIMS ARGS", "#FUNCTIONS", "RETURNF ARGS",
		"@MAIN", "#DIM USER_RESULT", "RETURN",
	}
	authority, claims := dynamicMethodAuthority(t, policy, texts, []proofsource.Line{{ID: 100, Line: 1, EndLine: 1, Text: "#DIM GLOBAL USER_VALUE", Active: true}}, "SAFE", "PURE", "STRING")
	for _, test := range []struct {
		name       string
		expression string
		fact       string
		want       bool
	}{
		{name: "numeric fallback mutation", expression: `GETMETH("ABS", SETVAR("USER_VALUE", 1), 1)`, want: false},
		{name: "numeric fallback disjoint mutation", expression: `GETMETH("ABS", SETVAR("OTHER", 1), 1)`, want: true},
		{name: "numeric fallback array mutation", expression: `GETMETH("ABS", SETVAR("OTHER:1", 1), 1)`, fact: "$ARRAY:OTHER:1", want: false},
		{name: "numeric fallback disjoint array mutation", expression: `GETMETH("ABS", SETVAR("OTHER:1", 1), 1)`, fact: "$ARRAY:OTHER:2", want: true},
		{name: "numeric fallback pure", expression: `GETMETH("ABS", 0, 1)`, want: true},
		{name: "spaced user name uses fallback", expression: `GETMETH(" PURE ", SETVAR("USER_VALUE", 1), 1)`, want: false},
		{name: "fullwidth spaced user name uses fallback", expression: `GETMETH("　PURE　", SETVAR("USER_VALUE", 1), 1)`, want: false},
		{name: "certified user fallback skipped", expression: `GETMETH("PURE", SETVAR("USER_VALUE", 1), 1)`, want: true},
		{name: "numeric wrapper rejects string method", expression: `GETMETH("STRING", 0, "plain")`, want: false},
		{name: "string wrapper rejects numeric method", expression: `GETMETHS("PURE", "", 1)`, want: false},
		{name: "string fallback mutation", expression: `GETMETHS("STRFORM", STRFORM("{SETVAR(\"USER_VALUE\",1)}"), "plain")`, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := dynamicMethodSite(t, authority, policy, test.expression)
			if test.fact != "" {
				witness.Fact = test.fact
			}
			witness.Token = claims["SAFE"].Preservation
			witness.Revision = witness.Token.SourceRevision()
			if got := VerifyRuntimeFactCallPreservation(witness); got != test.want {
				t.Fatalf("preservation=%v, want %v for %s", got, test.want, test.expression)
			}
		})
	}
}
