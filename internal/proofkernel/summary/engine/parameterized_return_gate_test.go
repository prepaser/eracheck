package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const (
	parameterizedGateConditionSource = "IF CHECK(0)"
	parameterizedGateDisabledSource  = "PRINTL disabled"
	parameterizedGateEntrySource     = "$ENTRY"
)

func parameterizedGateFunctions() []SummaryFunction {
	return []SummaryFunction{
		{
			Name: "PERCENT", Header: "@PERCENT(ARG)", ReturnDirective: "#FUNCTION",
			Parameters: []string{"ARG"}, RefParameters: []bool{false}, ParameterDefaults: []string{""}, ParameterOptional: []bool{true},
			CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF (ARG - RAND:100) > 0"}}},
			ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "(ARG-RAND:100)>0", ClaimDependencies: []uint64{1}, ClaimPure: true,
		},
		{
			Name: "CHECK", DefinitionIdentity: "common.erb:10", Header: "@CHECK(ARG = 100)", ReturnDirective: "#FUNCTION",
			RequestCapability: true, RequestParameterizedGate: true,
			Parameters: []string{"ARG"}, RefParameters: []bool{false}, ParameterDefaults: []string{"100"}, ParameterOptional: []bool{true},
			CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF PERCENT(ARG) ? ARG # 0"}}},
			Calls:        map[int][]SummaryCall{0: {{Target: "PERCENT"}}},
			ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimExpression: "PERCENT(ARG)?ARG#0", ClaimDependencies: []uint64{1}, ClaimPure: true,
		},
	}
}

func certifiedParameterizedGate(t *testing.T) gate2.ParameterizedReturnGate {
	t.Helper()
	verified := VerifySummaryClaims(parameterizedGateFunctions(), nil)["CHECK"]
	gate := verified.ParameterizedReturn
	if value, ok := gate.EvaluateLiteralZero(); !ok || value != 0 || gate.Name() != "CHECK" {
		t.Fatalf("parameterized gate = %q, %d, %t; fields=%#x calls=%t", gate.Name(), value, ok, verified.Fields, verified.CallClaims)
	}
	evidence := gate.Evidence()
	if evidence.Target != "CHECK" || evidence.DefinitionIdentity != "common.erb:10" || evidence.DefinitionSHA256 == "" || len(evidence.Helpers) != 1 || evidence.Helpers[0].Target != "PERCENT" {
		t.Fatalf("gate evidence = %#v", evidence)
	}
	return gate
}

func parameterizedGateCallCertificate(name string) expr.ExprCertificate {
	verified := VerifySummaryClaims(parameterizedGateFunctions(), nil)[name]
	bundle := SummaryCallCapability{Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}
	return expr.ExprCertificate{
		Summaries: summaryApplicationFacts{name: bundle},
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: name, Left: 2, First: 0, Count: 1},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
		},
		Args: []uint32{2}, Root: 1,
	}
}

func TestParameterizedReturnGateAuthenticatesStrictSourceAndPureHelper(t *testing.T) {
	certifiedParameterizedGate(t)
	for _, test := range []struct {
		name   string
		mutate func([]SummaryFunction)
	}{
		{"zero default", func(functions []SummaryFunction) { functions[1].Header = "@CHECK(ARG = 0)" }},
		{"unary default", func(functions []SummaryFunction) { functions[1].Header = "@CHECK(ARG = -1)" }},
		{"string formal", func(functions []SummaryFunction) {
			functions[1].Header, functions[1].Parameters = "@CHECK(ARGS = 100)", []string{"ARGS"}
		}},
		{"other formal", func(functions []SummaryFunction) {
			functions[1].Header, functions[1].Parameters = "@CHECK(VALUE = 100)", []string{"VALUE"}
		}},
		{"two formals", func(functions []SummaryFunction) {
			functions[1].Header, functions[1].Parameters, functions[1].RefParameters = "@CHECK(ARG = 100, OTHER = 1)", []string{"ARG", "OTHER"}, []bool{false, false}
		}},
		{"ref formal", func(functions []SummaryFunction) {
			functions[1].RefParameters, functions[1].Declarations = []bool{true}, []string{"#DIM REF ARG"}
		}},
		{"write", func(functions []SummaryFunction) {
			functions[1].CFG.Nodes = append([]graph.Node{{Source: "VALUE = 1"}}, functions[1].CFG.Nodes...)
		}},
		{"branch", func(functions []SummaryFunction) {
			functions[1].CFG.Nodes = append([]graph.Node{{Source: "IF FLAG"}}, functions[1].CFG.Nodes...)
		}},
		{"second return", func(functions []SummaryFunction) {
			functions[1].CFG.Nodes = append(functions[1].CFG.Nodes, graph.Node{Source: "RETURNF 0"})
		}},
		{"global dependency", func(functions []SummaryFunction) {
			functions[1].CFG.Nodes[0].Source, functions[1].ClaimExpression, functions[1].ClaimDependencies = "RETURNF VALUE", "VALUE", nil
			functions[1].ClaimGlobalDependencies = []string{"VALUE"}
			functions[1].GlobalDeclarations = []proofsource.GlobalDeclaration{testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL VALUE")}
		}},
		{"missing helper", func(functions []SummaryFunction) {
			functions[1].CFG.Nodes[0].Source = "RETURNF OTHER(ARG) ? ARG # 0"
			functions[1].Calls = map[int][]SummaryCall{0: {{Target: "OTHER"}}}
		}},
		{"impure helper", func(functions []SummaryFunction) { functions[0].CFG.Nodes[0].Source = "PRINTL bad" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			functions := parameterizedGateFunctions()
			test.mutate(functions)
			if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() != "" {
				t.Fatalf("unsafe parameterized gate certified: %#v", gate.Evidence())
			}
		})
	}
	functions := append(parameterizedGateFunctions(), parameterizedGateFunctions()[0])
	if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() != "" {
		t.Fatal("duplicate helper retained parameterized gate certification")
	}
}

func TestParameterizedReturnGateRequiresExplicitRequest(t *testing.T) {
	functions := parameterizedGateFunctions()
	functions[1].RequestParameterizedGate = false
	if gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn; gate.Name() != "" {
		t.Fatal("unrequested parameterized gate was certified")
	}
}

func TestParameterizedReturnGateBindsRuntimeContext(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	condition := parameterizedGateCallCertificate("CHECK")
	if value, ok := VerifyParameterizedGateCondition("CHECK(0)", condition, gate); !ok || value != 0 {
		t.Fatalf("baseline gate = %d, %t", value, ok)
	}
	exact := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	for name, mutate := range map[string]func(*expr.ExprCertificate){
		"name policy": func(c *expr.ExprCertificate) { c.NamePolicy = exact },
		"syntax policy": func(c *expr.ExprCertificate) {
			c.SyntaxPolicy = policy.SyntaxPolicy{CommandCaseSensitive: true, Configured: true}
		},
		"profile": func(c *expr.ExprCertificate) { c.Profile = value2.EngineEmueraEM },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := condition
			mutate(&candidate)
			if _, ok := VerifyParameterizedGateCondition("CHECK(0)", candidate, gate); ok {
				t.Fatal("gate crossed certificate runtime context")
			}
		})
	}
	for name, mutate := range map[string]func(*graph.CFGCertificate){
		"name policy": func(c *graph.CFGCertificate) { c.NamePolicy = exact },
		"profile":     func(c *graph.CFGCertificate) { c.Profile = value2.EngineEmueraEM },
	} {
		t.Run("cfg "+name, func(t *testing.T) {
			candidate := graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF CHECK(0)", Condition: condition}, {Source: "ENDIF"}}}
			mutate(&candidate)
			if CertifiesParameterizedCondition(candidate, gate, 0) {
				t.Fatal("gate crossed CFG runtime context")
			}
		})
	}
}

func TestParameterizedReturnGateRejectsSourceStaleCapabilityWithCurrentAuthority(t *testing.T) {
	oldReader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": {
		{ID: 1, Line: 1, EndLine: 1, Text: "@CHECK(ARG = 100)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF ARG + 0", Active: true},
	}}}
	oldCatalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(oldReader))
	defer oldCatalog.Release()
	oldFunction := parameterizedFunctionFromCatalogTest(t, oldCatalog, "CHECK", "RETURNF ARG + 0")
	oldResult := VerifySummaryClaims([]SummaryFunction{oldFunction}, nil)["CHECK"]
	if oldResult.ParameterizedReturn.Name() != "CHECK" || oldResult.Capability == nil {
		t.Fatal("old source did not issue a parameterized gate")
	}

	currentReader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": {
		{ID: 1, Line: 1, EndLine: 1, Text: "@CHECK(ARG = 100)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURNF ARG * 1", Active: true},
	}}}
	currentCatalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(currentReader))
	defer currentCatalog.Release()
	currentFunction := parameterizedFunctionFromCatalogTest(t, currentCatalog, "CHECK", "RETURNF ARG * 1")
	currentResult := VerifySummaryClaims([]SummaryFunction{currentFunction}, nil)["CHECK"]
	authority := NewCFGAuthority(currentCatalog, nil, value2.EngineCommon)
	condition := parameterizedGateCallCertificate("CHECK")
	condition.Summaries = summaryApplicationFacts{"CHECK": {Capability: oldResult.Capability, Revision: oldResult.Capability.SourceRevision()}}
	certificate := graph.CFGCertificate{
		NamePolicy: defaultNamePolicy(), SyntaxPolicy: defaultSyntaxPolicy(), Profile: value2.EngineCommon, Authority: authority,
		Nodes: []graph.Node{{Source: "IF CHECK(0)", Condition: condition}, {Source: "PRINTL current-live"}, {Source: "ENDIF"}},
	}
	if CertifiesParameterizedGateDisabledRegion(certificate, oldResult.ParameterizedReturn, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("source-stale parameterized gate disabled a current live region")
	}

	condition.Summaries = summaryApplicationFacts{"CHECK": {Capability: currentResult.Capability, Revision: currentResult.Capability.SourceRevision()}}
	certificate.Nodes[0].Condition = condition
	if !CertifiesParameterizedGateDisabledRegion(certificate, currentResult.ParameterizedReturn, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}) {
		t.Fatal("current parameterized gate did not certify its disabled region")
	}
}

func parameterizedFunctionFromCatalogTest(t *testing.T, catalog *graph.Context, name, returnSource string) SummaryFunction {
	t.Helper()
	snapshot, ok := catalog.SourceCatalog().InspectFunctionSnapshot(name)
	if !ok || !snapshot.Valid() {
		t.Fatal("function source could not be loaded")
	}
	function := summaryFunctionFromInspection(snapshot)
	function.ReturnDirective = "#FUNCTION"
	function.SyntaxPolicy = defaultSyntaxPolicy()
	function.Parameters = []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ParameterDefaults = []string{"100"}
	function.ParameterOptional = []bool{true}
	function.CFG = graph.CFGCertificate{NamePolicy: catalog.NamePolicy(), SyntaxPolicy: defaultSyntaxPolicy(), Profile: value2.EngineCommon, Nodes: []graph.Node{{Source: returnSource}}}
	function.Context = catalog
	function.RequestCapability = true
	function.RequestParameterizedGate = true
	function.ClaimEffects = summaryEffectEngine
	function.ClaimMayReturn = true
	function.ClaimPure = true
	return function
}

func TestParameterizedReturnGateImportsCertifiedExternalHelperToken(t *testing.T) {
	functions := parameterizedGateFunctions()
	helper := functions[0]
	helper.RequestPureToken = true
	helper.RequestCapability = true
	helperVerification := VerifySummaryClaims([]SummaryFunction{helper}, nil)["PERCENT"]
	functions[1].PureHelpers = []gate2.PureFunctionToken{helperVerification.PureFunction}
	external := map[string]*SummaryCapability{"PERCENT": helperVerification.Capability}
	gate := VerifySummaryClaims([]SummaryFunction{functions[1]}, external)["CHECK"].ParameterizedReturn
	if value, ok := gate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("external helper gate = %d, %t", value, ok)
	}
	if evidence := gate.Evidence(); len(evidence.Helpers) != 1 || evidence.Helpers[0] != helperVerification.PureFunction.Evidence() {
		t.Fatalf("external helper evidence = %#v", evidence)
	}
}

func TestPureFunctionTokenRequiresExplicitRequest(t *testing.T) {
	helper := parameterizedGateFunctions()[0]
	if token := VerifySummaryClaims([]SummaryFunction{helper}, nil)["PERCENT"].PureFunction; token.Name() != "" {
		t.Fatalf("unrequested pure token = %#v", token.Evidence())
	}
	helper.RequestPureToken = true
	if token := VerifySummaryClaims([]SummaryFunction{helper}, nil)["PERCENT"].PureFunction; token.Name() != "PERCENT" {
		t.Fatalf("requested pure token = %#v", token)
	}
}

func TestImportedPureHelpersCloneDeduplicateAndRejectInvalidNames(t *testing.T) {
	helper := parameterizedGateFunctions()[0]
	helper.RequestPureToken = true
	token := VerifySummaryClaims([]SummaryFunction{helper}, nil)["PERCENT"].PureFunction
	functions := []SummaryFunction{{Name: "CHECK", PureHelpers: []gate2.PureFunctionToken{token, token}}}
	imported := importedPureHelpers(functions)
	if len(imported) != 1 || imported["PERCENT"].Name() != "PERCENT" {
		t.Fatalf("deduplicated helpers = %#v", imported)
	}
	invalid := gate2.PureFunctionToken{}
	if imported := importedPureHelpers([]SummaryFunction{{PureHelpers: []gate2.PureFunctionToken{invalid}}}); len(imported) != 0 {
		t.Fatalf("invalid helper name imported = %#v", imported)
	}
	helper.DefinitionIdentity = "other.erb:1"
	conflict := VerifySummaryClaims([]SummaryFunction{helper}, nil)["PERCENT"].PureFunction
	if imported := importedPureHelpers([]SummaryFunction{{PureHelpers: []gate2.PureFunctionToken{token, conflict}}}); len(imported) != 0 {
		t.Fatalf("conflicting helpers imported = %#v", imported)
	}
}

func TestParameterizedReturnGateSourceCompilesWithoutCanonicalSummaryExpression(t *testing.T) {
	functions := parameterizedGateFunctions()
	for index := range functions {
		functions[index].ClaimExpression = ""
		functions[index].ClaimDependencies = nil
		functions[index].ClaimPure = false
	}
	gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn
	if value, ok := gate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("source-compiled gate = %d, %t", value, ok)
	}
}

func TestParameterizedReturnGateIgnoresConservativeAnalyzerStateClaims(t *testing.T) {
	function := parameterizedGateFunctions()[1]
	function.CFG.Nodes[0].Source = "RETURNF ARG ? ARG # 0"
	function.Calls = nil
	function.ClaimEffects = 0
	function.ClaimUnknown = summaryUnknownEffects
	function.ClaimWrites = summaryUnknownAllWrites
	function.ClaimMayReturn = false
	function.ClaimExpression = ""
	function.ClaimDependencies = nil
	function.ClaimPure = false
	gate := VerifySummaryClaims([]SummaryFunction{function}, nil)["CHECK"].ParameterizedReturn
	if value, ok := gate.EvaluateLiteralZero(); !ok || value != 0 {
		t.Fatalf("source gate with conservative analyzer claims = %d, %t", value, ok)
	}
}

func TestParameterizedGateConditionRequiresDirectZeroLeftmostAndShortCircuits(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	call := parameterizedGateCallCertificate("CHECK")
	if value, ok := VerifyParameterizedGateCondition("CHECK(0)", call, gate); !ok || value != 0 {
		t.Fatalf("direct condition = %d, %t", value, ok)
	}
	and := call
	and.Nodes = append(and.Nodes,
		expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
		expr.ExprNode{Kind: expr.ExprArray, Symbol: "TFLAG", First: 1, Count: 1},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 1, Right: 4},
		expr.ExprNode{Kind: expr.ExprFact, Symbol: "OTHER"},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 5, Right: 6},
	)
	and.Args = append(and.Args, 3)
	and.Root = 7
	if value, ok := VerifyParameterizedGateCondition("CHECK(0) && TFLAG:0 && OTHER", and, gate); !ok || value != 0 {
		t.Fatalf("leftmost and condition = %d, %t", value, ok)
	}
	for _, test := range []struct {
		name   string
		source string
		make   func() expr.ExprCertificate
	}{
		{"nonzero", "CHECK(1)", func() expr.ExprCertificate {
			candidate := parameterizedGateCallCertificate("CHECK")
			candidate.Nodes[2].Value = Constant(1)
			return candidate
		}},
		{"expression", "CHECK(0+0)", func() expr.ExprCertificate {
			candidate := parameterizedGateCallCertificate("CHECK")
			candidate.Nodes = append(candidate.Nodes, expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "+", Left: 2, Right: 3})
			candidate.Args[0] = 4
			return candidate
		}},
		{"right hand", "FLAG && CHECK(0)", func() expr.ExprCertificate {
			candidate := parameterizedGateCallCertificate("CHECK")
			candidate.Nodes = append(candidate.Nodes, expr.ExprNode{Kind: expr.ExprFact, Symbol: "FLAG"}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 3, Right: 1})
			candidate.Root = 4
			return candidate
		}},
		{"or", "CHECK(0) || FLAG", func() expr.ExprCertificate {
			candidate := parameterizedGateCallCertificate("CHECK")
			candidate.Nodes = append(candidate.Nodes, expr.ExprNode{Kind: expr.ExprFact, Symbol: "FLAG"}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "||", Left: 1, Right: 3})
			candidate.Root = 4
			return candidate
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, ok := VerifyParameterizedGateCondition(test.source, test.make(), gate); ok {
				t.Fatal("unsafe parameterized condition certified")
			}
		})
	}
}

func TestParameterizedGateDisabledRegionRequiresAuthenticatedShortCircuit(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	condition := parameterizedGateCallCertificate("CHECK")
	condition.Nodes = append(condition.Nodes,
		expr.ExprNode{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
		expr.ExprNode{Kind: expr.ExprArray, Symbol: "TFLAG", First: 1, Count: 1},
		expr.ExprNode{Kind: expr.ExprBinary, Symbol: "&&", Left: 1, Right: 4},
	)
	condition.Args = append(condition.Args, 3)
	condition.Root = 5
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF CHECK(0) && TFLAG:0", Condition: condition},
		{Source: parameterizedGateDisabledSource},
		{Source: "ENDIF"},
	}}
	witness := graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}
	if !CertifiesParameterizedGateDisabledRegion(certificate, gate, witness) || !CompileGateDisabledVerifier(certificate).CertifiesParameterized(gate, witness) {
		t.Fatal("parameterized disabled region was not certified")
	}
	condition.Nodes[2].Value = Constant(1)
	certificate.Nodes[0].Condition = condition
	if CertifiesParameterizedGateDisabledRegion(certificate, gate, witness) {
		t.Fatal("mutated actual retained certification")
	}
}

func TestParameterizedNestedGateDisabledRegionRequiresCertifiedParent(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	outer, inner := parameterizedGateCallCertificate("CHECK"), parameterizedGateCallCertificate("CHECK")
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: parameterizedGateConditionSource, Condition: outer},
		{Source: parameterizedGateConditionSource, Condition: inner},
		{Source: "PRINTL first"},
		{Source: "PRINTL second"},
		{Source: "ENDIF"},
		{Source: "ENDIF"},
	}}
	parent := graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2, 3}}
	witness := graph.ParameterizedNestedRegion{Condition: 1, Nodes: []int{2, 3}, Parent: parent}
	verifier := CompileGateDisabledVerifier(certificate)
	if !verifier.CertifiesParameterizedNested(gate, witness) || !CertifiesParameterizedNestedRegion(certificate, gate, witness) {
		t.Fatal("nested disabled region was not certified")
	}
	for _, test := range []struct {
		name   string
		mutate func(*graph.CFGCertificate, *graph.ParameterizedNestedRegion)
	}{
		{"forged parent", func(_ *graph.CFGCertificate, candidate *graph.ParameterizedNestedRegion) {
			candidate.Parent.Nodes = []int{1, 2}
		}},
		{"partial nodes", func(_ *graph.CFGCertificate, candidate *graph.ParameterizedNestedRegion) { candidate.Nodes = []int{2} }},
		{"outside parent", func(_ *graph.CFGCertificate, candidate *graph.ParameterizedNestedRegion) { candidate.Condition = 0 }},
		{"alternate entry", func(candidate *graph.CFGCertificate, _ *graph.ParameterizedNestedRegion) {
			candidate.Nodes = append(candidate.Nodes, graph.Node{Source: parameterizedGateEntrySource}, graph.Node{Source: "GOTO ENTRY"})
			candidate.Nodes[2].Source = parameterizedGateEntrySource
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, nested := certificate, witness
			candidate.Nodes = append([]graph.Node(nil), certificate.Nodes...)
			nested.Parent.Conditions = append([]int(nil), witness.Parent.Conditions...)
			nested.Parent.Nodes = append([]int(nil), witness.Parent.Nodes...)
			nested.Nodes = append([]int(nil), witness.Nodes...)
			test.mutate(&candidate, &nested)
			if CertifiesParameterizedNestedRegion(candidate, gate, nested) {
				t.Fatal("unsafe nested region was certified")
			}
		})
	}
}

func TestParameterizedConditionOnlyRequiresInactiveBody(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	condition := parameterizedGateCallCertificate("CHECK")
	empty := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: parameterizedGateConditionSource, Condition: condition},
		{Source: "ENDIF"},
	}}
	verifier := CompileGateDisabledVerifier(empty)
	if !verifier.CertifiesParameterizedCondition(gate, 0) || !CertifiesParameterizedCondition(empty, gate, 0) {
		t.Fatal("empty condition was not certified")
	}

	for _, test := range []struct {
		name        string
		certificate graph.CFGCertificate
	}{
		{"reportable body", graph.CFGCertificate{Nodes: []graph.Node{
			{Source: parameterizedGateConditionSource, Condition: condition}, {Source: parameterizedGateDisabledSource}, {Source: "ENDIF"},
		}}},
		{"alternate entry", graph.CFGCertificate{Nodes: []graph.Node{
			{Source: parameterizedGateConditionSource, Condition: condition}, {Source: parameterizedGateEntrySource}, {Source: "ENDIF"}, {Source: "GOTO ENTRY"},
		}}},
		{"mutated source", graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHECK(1)", Condition: condition}, {Source: "ENDIF"},
		}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if CertifiesParameterizedCondition(test.certificate, gate, 0) {
				t.Fatal("unsafe condition-only gate was certified")
			}
		})
	}
}

func TestParameterizedNestedConditionOnlyRequiresCertifiedParent(t *testing.T) {
	gate := certifiedParameterizedGate(t)
	outer, inner := parameterizedGateCallCertificate("CHECK"), parameterizedGateCallCertificate("CHECK")
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: parameterizedGateConditionSource, Condition: outer},
		{Source: parameterizedGateConditionSource, Condition: inner},
		{Source: "ENDIF"},
		{Source: "ENDIF"},
	}}
	parent := graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}
	verifier := CompileGateDisabledVerifier(certificate)
	if !verifier.CertifiesParameterizedNestedCondition(gate, parent, 1) || !CertifiesParameterizedNestedCondition(certificate, gate, parent, 1) {
		t.Fatal("nested empty condition was not certified")
	}
	for _, test := range []struct {
		name   string
		mutate func(*graph.CFGCertificate, *graph.GateDisabledRegion, *int)
	}{
		{"forged parent", func(_ *graph.CFGCertificate, parent *graph.GateDisabledRegion, _ *int) { parent.Nodes = nil }},
		{"outside parent", func(_ *graph.CFGCertificate, _ *graph.GateDisabledRegion, condition *int) { *condition = 0 }},
		{"reportable body", func(certificate *graph.CFGCertificate, parent *graph.GateDisabledRegion, _ *int) {
			certificate.Nodes = append(certificate.Nodes[:2], append([]graph.Node{{Source: parameterizedGateDisabledSource}}, certificate.Nodes[2:]...)...)
			parent.Nodes = []int{1, 2}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, candidateParent, nested := certificate, parent, 1
			candidate.Nodes = append([]graph.Node(nil), certificate.Nodes...)
			candidateParent.Conditions = append([]int(nil), parent.Conditions...)
			candidateParent.Nodes = append([]int(nil), parent.Nodes...)
			test.mutate(&candidate, &candidateParent, &nested)
			if CertifiesParameterizedNestedCondition(candidate, gate, candidateParent, nested) {
				t.Fatal("unsafe nested condition-only gate was certified")
			}
		})
	}
}

func FuzzParameterizedReturnGateDoesNotPanic(f *testing.F) {
	f.Add("@CHECK(ARG = 100)", "RETURNF PERCENT(ARG) ? ARG # 0", "CHECK(0) && FLAG")
	f.Add("@CHECK(ARG = 0)", "RETURNF ARG", "CHECK(0+0)")
	f.Fuzz(func(t *testing.T, header, body, condition string) {
		functions := parameterizedGateFunctions()
		functions[1].Header, functions[1].CFG.Nodes[0].Source = header, body
		gate := VerifySummaryClaims(functions, nil)["CHECK"].ParameterizedReturn
		certificate := parameterizedGateCallCertificate("CHECK")
		_, _ = gate.EvaluateLiteralZero()
		_, _ = VerifyParameterizedGateCondition(condition, certificate, gate)
		_ = CertifiesParameterizedGateDisabledRegion(graph.CFGCertificate{Nodes: []graph.Node{{Source: "SIF " + condition, Condition: certificate}, {Source: parameterizedGateDisabledSource}}}, gate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}})
		_ = CertifiesParameterizedNestedRegion(graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF " + condition, Condition: certificate}, {Source: "SIF " + condition, Condition: certificate}, {Source: parameterizedGateDisabledSource}, {Source: "ENDIF"}}}, gate, graph.ParameterizedNestedRegion{Condition: 1, Nodes: []int{2}, Parent: graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2}}})
		_ = CertifiesParameterizedCondition(graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF " + condition, Condition: certificate}, {Source: "ENDIF"}}}, gate, 0)
		_ = CertifiesParameterizedNestedCondition(graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF " + condition, Condition: certificate}, {Source: "IF " + condition, Condition: certificate}, {Source: "ENDIF"}, {Source: "ENDIF"}}}, gate, graph.GateDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}, 1)
	})
}
