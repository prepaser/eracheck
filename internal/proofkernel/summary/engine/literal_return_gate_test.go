package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const (
	gateHeaderWithArg = "@GATE(ARG)"
	gateEqualsOne     = "GATE() == 1"
)

func literalReturnFunction(value int) SummaryFunction {
	return SummaryFunction{
		Name: "GATE", Header: "@GATE", ReturnDirective: "#FUNCTION",
		RequestCapability: true,
		CFG:               graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + string(rune('0'+value))}}},
		ClaimEffects:      summaryEffectEngine, ClaimMayReturn: true, ClaimReturn: Constant(value), ClaimPure: true,
	}
}

func certifiedLiteralReturnGate(t *testing.T, value int) gate2.LiteralReturnGate {
	t.Helper()
	verified := VerifySummaryClaims([]SummaryFunction{literalReturnFunction(value)}, nil)["GATE"]
	if got, ok := verified.LiteralReturn.Value(); !ok || got != value || verified.LiteralReturn.Name() != "GATE" {
		t.Fatalf("literal return = %q, %d, %t; fields=%#x calls=%t", verified.LiteralReturn.Name(), got, ok, verified.Fields, verified.CallClaims)
	}
	return verified.LiteralReturn
}

func literalGateApplicationFixture(name string, value int) SummaryCallCapability {
	function := literalReturnFunction(value)
	function.Name, function.Header = name, "@"+name
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)[name].Capability
	return SummaryCallCapability{Capability: capability, Revision: capability.SourceRevision()}
}

func gateCallCertificate(name string, value int) expr.ExprCertificate {
	return expr.ExprCertificate{
		Summaries: summaryApplicationFacts{name: literalGateApplicationFixture(name, value)},
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: name, Left: 2},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(value)},
		},
		Root: 1,
	}
}

func gateComparisonCertificate(name string, value, literal int, operator string) expr.ExprCertificate {
	certificate := gateCallCertificate(name, value)
	certificate.Nodes = append(certificate.Nodes,
		expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(literal)},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: operator, Left: 1, Right: 3},
	)
	certificate.Root = 4
	return certificate
}

func TestLiteralReturnSummaryCertificationRequiresStrictSource(t *testing.T) {
	for _, value := range []int{0, 1} {
		function := literalReturnFunction(value)
		function.Header = " @gate() "
		function.ReturnDirective = " #function "
		function.CFG.Nodes = append([]graph.Node{{Source: "#DIM USER_N"}, {Source: ""}}, function.CFG.Nodes...)
		verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"]
		if got, ok := verified.LiteralReturn.Value(); !ok || got != value {
			t.Fatalf("literal %d certification = %d, %t; fields=%#x calls=%t", value, got, ok, verified.Fields, verified.CallClaims)
		}
	}
}

func TestLiteralReturnSummaryCertificationRejectsNonLiteralShapes(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*SummaryFunction)
	}{
		{"parameter", func(f *SummaryFunction) {
			f.Header, f.Parameters, f.RefParameters = gateHeaderWithArg, []string{"ARG"}, []bool{false}
		}},
		{"default parameter", func(f *SummaryFunction) {
			f.Header, f.Parameters, f.RefParameters = "@GATE(ARG = 0)", []string{"ARG"}, []bool{false}
		}},
		{"ref parameter", func(f *SummaryFunction) {
			f.Header, f.Parameters, f.RefParameters = gateHeaderWithArg, []string{"ARG"}, []bool{true}
			f.Declarations = []string{"#DIM REF ARG"}
		}},
		{"string function", func(f *SummaryFunction) { f.ReturnDirective, f.StringReturn = "#FUNCTIONS", true }},
		{"missing directive", func(f *SummaryFunction) { f.ReturnDirective = "" }},
		{"directive operand", func(f *SummaryFunction) { f.ReturnDirective = "#FUNCTION EXTRA" }},
		{"negative", func(f *SummaryFunction) { f.CFG.Nodes[0].Source, f.ClaimReturn = "RETURNF -1", Constant(-1) }},
		{"unary", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURNF +1" }},
		{"arithmetic", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURNF 0 + 1" }},
		{"string", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = `RETURNF "0"` }},
		{"identifier", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURNF FLAG" }},
		{"array", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURNF FLAG:0" }},
		{"call", func(f *SummaryFunction) { f.CFG.Nodes[0].Source = "RETURNF OTHER()" }},
		{"other literal", func(f *SummaryFunction) { f.CFG.Nodes[0].Source, f.ClaimReturn = "RETURNF 2", Constant(2) }},
		{"second return", func(f *SummaryFunction) { f.CFG.Nodes = append(f.CFG.Nodes, graph.Node{Source: "RETURNF 0"}) }},
		{"implicit return", func(f *SummaryFunction) { f.CFG.Nodes = nil }},
		{"branch", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "IF 1"}}, f.CFG.Nodes...) }},
		{"assignment", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "VALUE = 1"}}, f.CFG.Nodes...) }},
		{"call statement", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "CALL OTHER"}}, f.CFG.Nodes...) }},
		{"label", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "$ENTRY"}}, f.CFG.Nodes...) }},
		{"function header", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "@OTHER"}}, f.CFG.Nodes...) }},
		{"unrelated directive", func(f *SummaryFunction) { f.CFG.Nodes = append([]graph.Node{{Source: "#PRI"}}, f.CFG.Nodes...) }},
		{"forged blank node", func(f *SummaryFunction) {
			f.CFG.Nodes = []graph.Node{{Command: "RETURNF"}, {Source: ""}}
		}},
		{"wrong return claim", func(f *SummaryFunction) { f.ClaimReturn = Constant(1) }},
		{"missing return claim", func(f *SummaryFunction) { f.ClaimMayReturn = false }},
		{"impure claim", func(f *SummaryFunction) { f.ClaimPure = false }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			function := literalReturnFunction(0)
			test.mutate(&function)
			if _, ok := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"].LiteralReturn.Value(); ok {
				t.Fatal("non-literal return was certified")
			}
		})
	}
}

func TestLiteralReturnSummaryCertificationRejectsDuplicateFunction(t *testing.T) {
	first, second := literalReturnFunction(0), literalReturnFunction(0)
	second.Header = "@gate"
	verified := VerifySummaryClaims([]SummaryFunction{first, second}, nil)["GATE"]
	if _, ok := verified.LiteralReturn.Value(); ok {
		t.Fatal("duplicate function was certified")
	}
}

func TestLiteralReturnGateConditionAuthenticatesCompleteSyntax(t *testing.T) {
	gate := certifiedLiteralReturnGate(t, 0)
	certificate := gateComparisonCertificate("GATE", 0, 1, "==")
	if value, ok := VerifyLiteralReturnGateCondition(gateEqualsOne, certificate, gate); !ok || value != 0 {
		t.Fatalf("gate condition = %d, %t", value, ok)
	}

	tests := []struct {
		name   string
		source string
		mutate func(*expr.ExprCertificate, *gate2.LiteralReturnGate)
	}{
		{"source", "GATE() != 1", nil},
		{"provenance", gateEqualsOne, func(c *expr.ExprCertificate, _ *gate2.LiteralReturnGate) {
			c.Nodes[1].Provenance = expr.BuiltinProvenance
		}},
		{"name", "OTHER() == 1", func(c *expr.ExprCertificate, _ *gate2.LiteralReturnGate) { c.Nodes[1].Symbol = "OTHER" }},
		{"invalid gate", gateEqualsOne, func(_ *expr.ExprCertificate, g *gate2.LiteralReturnGate) { *g = gate2.LiteralReturnGate{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := certificate
			candidate.Nodes = append([]expr.ExprNode(nil), certificate.Nodes...)
			candidateGate := gate
			if test.mutate != nil {
				test.mutate(&candidate, &candidateGate)
			}
			if _, ok := VerifyLiteralReturnGateCondition(test.source, candidate, candidateGate); ok {
				t.Fatal("mutated gate condition was certified")
			}
		})
	}
}

func TestLiteralReturnGateRejectsSourceStaleCapabilityWithCurrentAuthority(t *testing.T) {
	oldReader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": {
		{ID: 1, Line: 1, EndLine: 1, Text: "@F", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF 0", Active: true},
	}}}
	oldCatalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(oldReader))
	defer oldCatalog.Release()
	oldFunction := summaryFunctionFromCatalogTest(t, oldCatalog, "F", "RETURNF 0")
	oldResult := VerifySummaryClaims([]SummaryFunction{oldFunction}, nil)["F"]
	if oldResult.LiteralReturn.Name() != "F" || oldResult.Capability == nil {
		t.Fatal("old source did not issue a literal gate")
	}

	currentReader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": {
		{ID: 1, Line: 1, EndLine: 1, Text: "@F", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF 1", Active: true},
	}}}
	currentCatalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(currentReader))
	defer currentCatalog.Release()
	currentFunction := summaryFunctionFromCatalogTest(t, currentCatalog, "F", "RETURNF 1")
	currentResult := VerifySummaryClaims([]SummaryFunction{currentFunction}, nil)["F"]
	authority := NewCFGAuthority(currentCatalog, nil, value2.EngineCommon)
	condition := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F"}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)}, {Kind: expr.ExprBinary, Symbol: "==", Left: 1, Right: 2}},
		Root:  3, Source: "F() == 1", Summaries: summaryApplicationFacts{"F": {Capability: oldResult.Capability, Revision: oldResult.Capability.SourceRevision()}},
	}
	certificate := graph.CFGCertificate{
		NamePolicy: defaultNamePolicy(), SyntaxPolicy: defaultSyntaxPolicy(), Profile: value2.EngineCommon, Authority: authority,
		Nodes: []graph.Node{{Source: "IF F() == 1", Condition: condition}, {Source: "PRINTL current-live"}, {Source: "ENDIF"}},
	}
	if CertifiesGateDisabledRegion(certificate, oldResult.LiteralReturn, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("source-stale literal gate disabled a current live region")
	}

	condition.Summaries = summaryApplicationFacts{"F": {Capability: currentResult.Capability, Revision: currentResult.Capability.SourceRevision()}}
	certificate.Nodes[0].Condition = condition
	noAuthority := certificate
	noAuthority.Authority = nil
	if CertifiesGateDisabledRegion(noAuthority, oldResult.LiteralReturn, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("source-stale literal gate crossed a mismatched no-authority capability")
	}
	if CertifiesGateDisabledRegion(certificate, currentResult.LiteralReturn, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("current literal gate disabled a live region")
	}
}

func summaryFunctionFromCatalogTest(t *testing.T, catalog *graph.Context, name, returnSource string) SummaryFunction {
	t.Helper()
	snapshot, ok := catalog.SourceCatalog().InspectFunctionSnapshot(name)
	if !ok || !snapshot.Valid() {
		t.Fatal("function source could not be loaded")
	}
	function := summaryFunctionFromInspection(snapshot)
	function.ReturnDirective = "#FUNCTION"
	function.SyntaxPolicy = defaultSyntaxPolicy()
	function.CFG = graph.CFGCertificate{NamePolicy: catalog.NamePolicy(), SyntaxPolicy: defaultSyntaxPolicy(), Profile: value2.EngineCommon, Nodes: []graph.Node{{Source: returnSource}}}
	function.Context = catalog
	function.RequestCapability = true
	function.ClaimEffects = summaryEffectEngine
	function.ClaimMayReturn = true
	function.ClaimReturn = Constant(int(returnSource[len(returnSource)-1] - '0'))
	function.ClaimPure = true
	return function
}

func TestLiteralReturnGateConditionRejectsArgumentsOtherCallsAndDeadUse(t *testing.T) {
	gate := certifiedLiteralReturnGate(t, 0)
	argument := gateCallCertificate("GATE", 0)
	argument.Nodes = append(argument.Nodes, expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)})
	argument.Args = []uint32{3}
	argument.Nodes[1].First, argument.Nodes[1].Count = 0, 1

	otherCall := gateCallCertificate("GATE", 0)
	otherCall.Nodes = append(otherCall.Nodes,
		expr.ExprNode{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "OTHER", Left: 2},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 1, Right: 3},
	)
	otherCall.Root = 4

	dead := gateCallCertificate("GATE", 0)
	dead.Nodes = append(dead.Nodes,
		expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 3, Right: 1},
	)
	dead.Root = 4

	duplicate := gateCallCertificate("GATE", 0)
	duplicate.Nodes = append(duplicate.Nodes,
		expr.ExprNode{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "GATE", Left: 2},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "||", Left: 1, Right: 3},
	)
	duplicate.Root = 4

	for _, test := range []struct {
		name, source string
		certificate  expr.ExprCertificate
	}{
		{"argument", "GATE(1)", argument},
		{"other call", "GATE() && OTHER()", otherCall},
		{"dead short circuit", "0 && GATE()", dead},
		{"duplicate", "GATE() || GATE()", duplicate},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, ok := VerifyLiteralReturnGateCondition(test.source, test.certificate, gate); ok {
				t.Fatal("unsafe gate condition was certified")
			}
		})
	}
}

func TestLiteralReturnGateDisabledRegionRequiresCompleteCoverage(t *testing.T) {
	gate := certifiedLiteralReturnGate(t, 0)
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF GATE() == 1", Condition: gateComparisonCertificate("GATE", 0, 1, "==")},
		{Source: "PRINTL first"},
		{Source: "PRINTL second"},
		{Source: "ENDIF"},
	}}
	witness := graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2}}
	verifier := CompileGateDisabledVerifier(certificate)
	if !verifier.Certifies(gate, witness) || !CertifiesGateDisabledRegion(certificate, gate, witness) {
		t.Fatal("gate-disabled region was not certified")
	}
	witness.Nodes = []int{1}
	if verifier.Certifies(gate, witness) {
		t.Fatal("partial region was certified")
	}
	certificate.Nodes[0].Source = "IF GATE() != 1"
	if CertifiesGateDisabledRegion(certificate, gate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2}}) {
		t.Fatal("mismatched source was certified")
	}
}

func TestLiteralReturnGateDisabledRegionSupportsTrueElseAndSharedGate(t *testing.T) {
	trueGate := certifiedLiteralReturnGate(t, 1)
	trueCertificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF GATE()", Condition: gateCallCertificate("GATE", 1)},
		{Source: "PRINTL live"},
		{Source: "ELSE"},
		{Source: "PRINTL dead"},
		{Source: "ENDIF"},
	}}
	if !CertifiesGateDisabledRegion(trueCertificate, trueGate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{3}}) {
		t.Fatal("true gate ELSE region was not certified")
	}

	falseGate := certifiedLiteralReturnGate(t, 0)
	shared := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "SIF GATE()", Condition: gateCallCertificate("GATE", 0)},
		{Source: "PRINTL first"},
		{Source: "SIF !GATE()", Condition: expr.ExprCertificate{
			Summaries: summaryApplicationFacts{"GATE": literalGateApplicationFixture("GATE", 0)},
			Nodes: []expr.ExprNode{
				{},
				{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "GATE", Left: 2},
				{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
				{Kind: expr.ExprUnary, Symbol: "!", Left: 1},
			}, Root: 3,
		}},
		{Source: "PRINTL live"},
	}}
	if !CertifiesGateDisabledRegion(shared, falseGate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("shared false gate region was not certified")
	}
}

func TestLiteralReturnGateDisabledRegionRejectsAlternateLabelEntry(t *testing.T) {
	gate := certifiedLiteralReturnGate(t, 0)
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF GATE()", Condition: gateCallCertificate("GATE", 0)},
		{Source: "$ENTRY"},
		{Source: "PRINTL reached by label"},
		{Source: "ENDIF"},
		{Source: "GOTO ENTRY"},
	}}
	if CertifiesGateDisabledRegion(certificate, gate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{2}}) {
		t.Fatal("region with an alternate label entry was certified")
	}
}

func FuzzLiteralReturnGateVerificationDoesNotPanic(f *testing.F) {
	f.Add("@GATE", "#FUNCTION", "RETURNF 0", "GATE()")
	f.Add("@GATE(ARG)", "#FUNCTIONS", "RETURNF -1", "0 && GATE()")
	f.Fuzz(func(t *testing.T, header, directive, body, condition string) {
		function := literalReturnFunction(0)
		function.Header, function.ReturnDirective = header, directive
		function.CFG.Nodes[0].Source = body
		verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["GATE"]
		certificate := gateCallCertificate("GATE", 0)
		_, _ = VerifyLiteralReturnGateCondition(condition, certificate, verified.LiteralReturn)
		_ = CertifiesGateDisabledRegion(
			graph.CFGCertificate{Nodes: []graph.Node{{Source: "SIF " + condition, Condition: certificate}, {Source: "PRINTL dead"}}},
			verified.LiteralReturn,
			graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}},
		)
	})
}
