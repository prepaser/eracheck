package engine

import (
	"crypto/sha256"
	"fmt"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const returnArgPlusOne = "RETURNF ARG + 1"

const (
	returnOne          = "RETURNF 1"
	summaryRefArg      = "#DIM REF ARG"
	globalERHOne       = "global.erh:1"
	summarySetArg      = "@SET(ARG)"
	assignArgOne       = "ARG = 1"
	tableZeroGlobalKey = "$ARRAY:TABLE:0"
)

func testSummaryDeclaration(identity, source string) proofsource.GlobalDeclaration {
	digest := sha256.Sum256([]byte(source))
	return proofsource.GlobalDeclaration{Identity: identity, Source: source, SHA256: fmt.Sprintf("%x", digest)}
}

func TestVerifySummariesFixedPoint(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "STOP", Profile: value.EngineEmueraEM,
			CFG: graph.CFGCertificate{Profile: value.EngineEmueraEM, Nodes: []graph.Node{
				{Source: "CALL STOP"},
			}},
			Calls: map[int][]SummaryCall{0: {{Target: "STOP"}}}, ClaimEffects: 1,
		},
		{
			Name: "VALUE", Profile: value.EngineEmueraEM,
			CFG: graph.CFGCertificate{Profile: value.EngineEmueraEM, Nodes: []graph.Node{
				{Source: "CALL READ"},
				{Source: returnOne},
			}},
			Calls: map[int][]SummaryCall{0: {{Target: "READ"}}}, ClaimEffects: 5, ClaimMayReturn: true,
		},
	}
	external := map[string]*SummaryCapability{
		"READ": testEffectCapability(t, "READ", `MAP_CREATE "x"`, summaryEffectMap, value.EngineEmueraEM),
	}
	if !VerifySummaries(functions, external) {
		t.Fatal("valid recursive summary fixed point was rejected")
	}
	functions[1].ClaimEffects = 1
	if VerifySummaries(functions, external) {
		t.Fatal("missing transitive effect was accepted")
	}
	fields := VerifySummaryFields(functions, external)["VALUE"]
	if fields&SummaryEffects != 0 || fields&(SummaryUnknownEffects|SummaryWrites|SummaryMayReturn) !=
		SummaryUnknownEffects|SummaryWrites|SummaryMayReturn {
		t.Fatalf("field certification = %04b", fields)
	}
	functions[1].ClaimEffects = 5
	functions[1].ClaimWrites = 1
	if VerifySummaries(functions, external) {
		t.Fatal("invented transitive write was accepted")
	}
}

func TestVerifySummariesUsesNormalizedResultKey(t *testing.T) {
	function := SummaryFunction{
		Name: "f", Header: "@f",
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
	if !VerifySummaries([]SummaryFunction{function}, nil) {
		t.Fatalf("lowercase summary was not looked up by its normalized key: %+v", VerifySummaryFields([]SummaryFunction{function}, nil))
	}
}

func TestVerifySummariesRequiresSourceCompleteCallClaims(t *testing.T) {
	function := SummaryFunction{
		Name: "MAIN", Header: "@MAIN",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "CALL RIGHT"},
			{Source: returnOne},
		}},
		Calls:          map[int][]SummaryCall{0: {{Target: "WRONG"}}},
		ClaimEffects:   summaryEffectEngine | summaryEffectCharacter,
		ClaimMayReturn: true,
	}
	external := map[string]*SummaryCapability{
		"WRONG": testEffectCapability(t, "WRONG", `MAP_CREATE "x"`, summaryEffectMap, value.EngineEmueraEM),
		"RIGHT": testEffectCapability(t, "RIGHT", "ADDVOIDCHARA", summaryEffectCharacter),
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, external)["MAIN"]
	if fields != 0 {
		t.Fatalf("forged call claim certified fields %#x", fields)
	}
	function.Calls = nil
	fields = VerifySummaryFields([]SummaryFunction{function}, external)["MAIN"]
	if fields != 0 {
		t.Fatalf("omitted call claim certified fields %#x", fields)
	}
	function.Calls = map[int][]SummaryCall{0: {{Target: "RIGHT"}}}
	if fields = VerifySummaryFields([]SummaryFunction{function}, external)["MAIN"]; fields&SummaryEffects == 0 {
		t.Fatal("matching source-complete claim was rejected")
	}
}

func TestUnifiedSummaryDataflowProducesAllFields(t *testing.T) {
	function := SummaryFunction{
		Name: "WRITE", Header: "@WRITE(ARG)", Parameters: []string{"ARG"},
		RefParameters: []bool{true}, Declarations: []string{summaryRefArg},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG = 5"},
			{Source: "ARG:1 = 5"},
			{Source: "GLOBAL = 5"},
			{Source: "RETURNF 0"},
		}},
		ClaimRefElements:  map[int]map[string]value.Value{0: {":1": Constant(5)}},
		ClaimGlobalValues: map[string]value.Value{"GLOBAL": Constant(5)},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration(globalERHOne, "#DIM GLOBAL"),
		},
	}
	compiled := Compile(function.CFG)
	expressions := newSummaryExpressionCache()
	flow := summaryDataflow(
		function, compileSummaryProgram(function, nil, expressions), nil,
		make([]bool, len(function.CFG.Nodes)), compiled,
	)
	if !flow.mayReturn || len(flow.reachable) == 0 {
		t.Fatalf("unified control flow = %#v", flow)
	}
	if flow.refs[0] != Constant(5) || !flow.refKnown[0] ||
		flow.refElements[0][":1"] != Constant(5) || !flow.refElementKnown[0][":1"] ||
		flow.globals["GLOBAL"] != Constant(5) || !flow.globalKnown["GLOBAL"] {
		t.Fatalf("unified post-state = %#v", flow)
	}
}

func TestSummaryGlobalDependencyIsSourceAuthenticated(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", ReturnDirective: "#FUNCTION", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_G + ARG"}}},
		ClaimEffects: 1, ClaimMayReturn: true,
		ClaimExpression: "(USER_G)+(ARG)", ClaimDependencies: []uint64{1},
		ClaimGlobalDependencies: []string{"USER_G"}, ClaimPure: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration(globalERHOne, "#DIM USER_G"),
		},
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)["VALUE"]
	want := SummaryReturnExpression | SummaryDependencies | SummaryPurity
	if fields&want != want {
		t.Fatalf("global dependency fields = %09b", fields)
	}
	function.ClaimGlobalDependencies = []string{"OTHER"}
	fields = VerifySummaryFields([]SummaryFunction{function}, nil)["VALUE"]
	if fields&SummaryDependencies != 0 {
		t.Fatal("mutated global dependency was certified")
	}
}

func TestSummaryGlobalElementDependencyIsSourceAuthenticated(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Header: "@VALUE(ARG)", ReturnDirective: "#FUNCTION", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF USER_G:1 + ARG"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
		ClaimExpression: "(USER_G:1)+(ARG)", ClaimDependencies: []uint64{1},
		ClaimGlobalElementDependencies: []string{"$ARRAY:USER_G:1"}, ClaimPure: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration(globalERHOne, "#DIM USER_G,2"),
		},
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)["VALUE"]
	want := SummaryReturnExpression | SummaryDependencies | SummaryPurity
	if fields&want != want {
		t.Fatalf("global element dependency fields = %09b", fields)
	}
	function.ClaimGlobalElementDependencies[0] = "$ARRAY:USER_G:0"
	if fields = VerifySummaryFields([]SummaryFunction{function}, nil)["VALUE"]; fields&SummaryDependencies != 0 {
		t.Fatal("mutated global element dependency was certified")
	}
}

func TestVerifySummariesTailReturn(t *testing.T) {
	function := SummaryFunction{
		Name:           "TAIL",
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "JUMP VALUE"}}},
		Calls:          map[int][]SummaryCall{0: {{Target: "VALUE", Tail: true}}},
		ClaimEffects:   1,
		ClaimMayReturn: true,
	}
	if !VerifySummaries([]SummaryFunction{function}, map[string]*SummaryCapability{
		"VALUE": testSummaryCapability(t, SummaryFunction{
			Name: "VALUE", Header: "@VALUE", ClaimMayReturn: true,
		}),
	}) {
		t.Fatal("returning tail call was rejected")
	}
}

func TestVerifySummaryReturnFieldsFromSource(t *testing.T) {
	function := SummaryFunction{
		Name: "ADD", Header: "@ADD(VALUE)", ReturnDirective: "#FUNCTION", Parameters: []string{"VALUE"}, RefParameters: []bool{false}, Declarations: []string{"#DIM DYNAMIC VALUE"},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF VALUE + 1"}}},
		ClaimMayReturn: true, ClaimExpression: "(VALUE)+(1)",
		ClaimDependencies: []uint64{1}, ClaimPure: true,
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)["ADD"]
	want := SummaryMayReturn | SummaryReturnExpression | SummaryDependencies | SummaryPurity
	if fields&want != want || fields&SummaryReturnValue != 0 {
		t.Fatalf("parameter return certification = %09b", fields)
	}

	function.Name = "CONST"
	function.Header = "@CONST"
	function.Parameters = nil
	function.RefParameters = nil
	function.CFG.Nodes[0].Source = "RETURNF 4 * 2"
	function.ClaimExpression = ""
	function.ClaimDependencies = nil
	function.ClaimReturn = Constant(8)
	fields = VerifySummaryFields([]SummaryFunction{function}, nil)["CONST"]
	if fields&(SummaryReturnValue|SummaryPurity) != SummaryReturnValue|SummaryPurity {
		t.Fatalf("constant return certification = %09b", fields)
	}

	function.CFG.Nodes[0].Source = "RETURNF 9"
	if fields = VerifySummaryFields([]SummaryFunction{function}, nil)["CONST"]; fields&SummaryReturnValue != 0 {
		t.Fatal("mutated return source retained value certification")
	}
}

func TestVerifySummaryRetainsEquivalentReachableReturnExpressions(t *testing.T) {
	function := SummaryFunction{
		Name: "WRAP", Header: "@WRAP(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF ARG == 0"},
			{Source: returnArgPlusOne},
			{Source: "ELSE"},
			{Source: returnArgPlusOne},
			{Source: "ENDIF"},
		}},
		ClaimMayReturn: true, ClaimExpression: "(ARG)+(1)",
		ClaimDependencies: []uint64{1}, ClaimPure: true,
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)["WRAP"]
	want := SummaryReturnExpression | SummaryDependencies | SummaryPurity
	if fields&want != want {
		t.Fatalf("equivalent branch return certification = %09b", fields)
	}

	function.CFG.Nodes[3].Source = "RETURNF ARG + 2"
	fields = VerifySummaryFields([]SummaryFunction{function}, nil)["WRAP"]
	if fields&(SummaryReturnExpression|SummaryDependencies) != 0 {
		t.Fatalf("mixed branch return certification = %09b", fields)
	}

	function.CFG.Nodes = []graph.Node{
		{Source: "IF ARG == 0"},
		{Source: returnArgPlusOne},
		{Source: "ENDIF"},
	}
	fields = VerifySummaryFields([]SummaryFunction{function}, nil)["WRAP"]
	if fields&(SummaryReturnExpression|SummaryDependencies) != 0 {
		t.Fatalf("partial branch return certification = %09b", fields)
	}
}

func TestVerifySummaryRefPostStateFromSource(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: summarySetArg, Declarations: []string{summaryRefArg},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF FLAG"},
			{Source: assignArgOne},
			{Source: "ELSE"},
			{Source: assignArgOne},
			{Source: "ENDIF"},
			{Source: "RETURN"},
		}},
		ClaimMayReturn: true, ClaimRefValues: map[int]value.Value{0: Constant(1)},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if !verified.RefValues[0] {
		t.Fatalf("REF post-state certification = %#v", verified)
	}
	function.CFG.Nodes[3].Source = "ARG = 2"
	if verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]; verified.RefValues[0] {
		t.Fatal("mixed REF post-state was certified")
	}
}

func TestVerifySummarySignatureMutationSuppressesFields(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: summarySetArg, Declarations: []string{summaryRefArg},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: assignArgOne}, {Source: returnOne}}},
		ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimPure: false,
		ClaimRefValues: map[int]value.Value{0: Constant(1)},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.Fields&SummaryReturnValue == 0 || !verified.RefValues[0] {
		t.Fatalf("valid signature fields = %#v", verified)
	}
	for _, mutate := range []func(*SummaryFunction){
		func(f *SummaryFunction) { f.Header = "@OTHER(ARG)" },
		func(f *SummaryFunction) { f.Header = "@SET(OTHER)" },
		func(f *SummaryFunction) { f.Declarations = nil },
	} {
		changed := function
		mutate(&changed)
		verified = VerifySummaryClaims([]SummaryFunction{changed}, nil)["SET"]
		if verified.Fields&(SummaryReturnValue|SummaryReturnExpression|SummaryDependencies|SummaryPurity) != 0 || verified.RefValues[0] {
			t.Fatalf("mutated signature certified source fields = %#v", verified)
		}
	}
}

func TestVerifySummaryCommaAndIndexedSignatures(t *testing.T) {
	for _, header := range []string{"@VALUE, ARG", "@VALUE(ARG:0)"} {
		function := SummaryFunction{
			Name: "VALUE", Header: header, Parameters: []string{"ARG"}, RefParameters: []bool{false},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: returnOne}}},
			ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimPure: true,
		}
		fields := VerifySummaryFields([]SummaryFunction{function}, nil)["VALUE"]
		if fields&(SummaryReturnValue|SummaryPurity) != SummaryReturnValue|SummaryPurity {
			t.Fatalf("%q fields = %010b", header, fields)
		}
	}
}

func TestVerifySummaryInterproceduralReturnAndUnknownRefWrite(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "ADD", Header: "@ADD(VALUE)", Parameters: []string{"VALUE"}, RefParameters: []bool{false},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF VALUE + 1"}}},
			ClaimMayReturn: true, ClaimExpression: "(VALUE)+(1)",
			ClaimDependencies: []uint64{1}, ClaimPure: true,
		},
		{
			Name: "RESULT", Header: "@RESULT",
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ADD(2)"}}},
			Calls:          map[int][]SummaryCall{0: {{Target: "ADD"}}},
			ClaimMayReturn: true, ClaimReturn: Constant(3), ClaimPure: true,
		},
	}
	fields := VerifySummaryFields(functions, nil)
	if fields["RESULT"]&(SummaryReturnValue|SummaryPurity) != SummaryReturnValue|SummaryPurity {
		t.Fatalf("interprocedural return fields = %010b", fields["RESULT"])
	}

	ref := SummaryFunction{
		Name: "MUTATE", Header: "@MUTATE(ARG)", Declarations: []string{summaryRefArg},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: assignArgOne}, {Source: "ARG += 1"}, {Source: "RETURN"},
		}},
		ClaimMayReturn: true, ClaimRefValues: map[int]value.Value{0: Constant(1)},
	}
	if got := VerifySummaryClaims([]SummaryFunction{ref}, nil)["MUTATE"]; got.RefValues[0] {
		t.Fatalf("compound REF mutation retained post-state = %#v", got)
	}
}

func TestVerifySummaryColonBuiltinCall(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "PERCENT", Header: "@PERCENT(ARG)", ReturnDirective: "#FUNCTION", Parameters: []string{"ARG"}, RefParameters: []bool{false},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF (ARG - RAND:100) > 0"}}},
			ClaimMayReturn: true, ClaimExpression: "(ARG-RAND:100)>0",
			ClaimDependencies: []uint64{1}, ClaimPure: true,
		},
		{
			Name: "CHECK", Header: "@CHECK(ARG)", ReturnDirective: "#FUNCTION", Parameters: []string{"ARG"}, RefParameters: []bool{false},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF PERCENT(ARG) ? ARG # 0"}}},
			Calls:          map[int][]SummaryCall{0: {{Target: "PERCENT"}}},
			ClaimMayReturn: true, ClaimExpression: "PERCENT(ARG)?ARG#0",
			ClaimDependencies: []uint64{1}, ClaimPure: true,
		},
		{
			Name: "ZERO", Header: "@ZERO", ReturnDirective: "#FUNCTION",
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF CHECK(0)"}}},
			Calls:          map[int][]SummaryCall{0: {{Target: "CHECK"}}},
			ClaimMayReturn: true, ClaimReturn: Constant(0), ClaimPure: true,
		},
	}
	fields := VerifySummaryFields(functions, nil)
	if fields["ZERO"]&SummaryPurity != 0 {
		t.Fatalf("nondeterministic colon builtin retained purity = %010b", fields["ZERO"])
	}
}

func TestVerifySummaryPartialRefWriteIsNotCertified(t *testing.T) {
	function := SummaryFunction{
		Name: "PARTIAL", Header: "@PARTIAL(ARG)", Declarations: []string{summaryRefArg},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF FLAG"}, {Source: assignArgOne}, {Source: "ENDIF"}, {Source: "RETURN"},
		}},
		ClaimMayReturn: true, ClaimRefValues: map[int]value.Value{0: Constant(1)},
	}
	if fields := VerifySummaryClaims([]SummaryFunction{function}, nil)["PARTIAL"]; fields.RefValues[0] {
		t.Fatalf("partial REF write certified = %#v", fields)
	}
}

func TestVerifySummaryElementAndGlobalPostStateFromSource(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: summarySetArg, Declarations: []string{summaryRefArg},
		Parameters: []string{"ARG"}, RefParameters: []bool{true},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL TABLE, 2"),
			testSummaryDeclaration("globals.erh:2", "#DIM GLOBAL VALUE"),
		},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG:1 = 7"},
			{Source: "TABLE:0 = ARG:1"},
			{Source: "VALUE = 7"},
			{Source: "RETURN"},
		}},
		ClaimMayReturn:   true,
		ClaimRefElements: map[int]map[string]value.Value{0: {":1": Constant(7)}},
		ClaimGlobalValues: map[string]value.Value{
			tableZeroGlobalKey: Constant(7), "VALUE": Constant(7),
		},
	}
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if !verified.RefElements[0][":1"] || !verified.Globals[tableZeroGlobalKey] || !verified.Globals["VALUE"] {
		t.Fatalf("post-state certification = %#v", verified)
	}
	function.CFG.Nodes[0].Source = "SIF FLAG"
	function.CFG.Nodes = append(function.CFG.Nodes[:1], append([]graph.Node{{Source: "ARG:1 = 7"}}, function.CFG.Nodes[1:]...)...)
	verified = VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	if verified.RefElements[0][":1"] || verified.Globals[tableZeroGlobalKey] {
		t.Fatalf("partial post-state certification = %#v", verified)
	}
}

func TestVerifySummaryGlobalDeclarationMutationSuppressesClaim(t *testing.T) {
	function := SummaryFunction{
		Name: "SET", Header: "@SET",
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL VALUE")},
		CFG:                graph.CFGCertificate{Nodes: []graph.Node{{Source: "VALUE = 3"}, {Source: "RETURN"}}},
		ClaimMayReturn:     true, ClaimGlobalValues: map[string]value.Value{"VALUE": Constant(3)},
	}
	if !VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"].Globals["VALUE"] {
		t.Fatal("valid global declaration was not certified")
	}
	function.GlobalDeclarations[0].Source = "#DIM GLOBAL OTHER"
	if VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"].Globals["VALUE"] {
		t.Fatal("mutated global declaration retained certification")
	}
}

func TestVerifyRecursiveSummaryConvergesConservatively(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "LEFT", Header: "@LEFT",
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF RIGHT()"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "RIGHT"}}}, ClaimMayReturn: true,
		},
		{
			Name: "RIGHT", Header: "@RIGHT",
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF LEFT()"}}},
			Calls: map[int][]SummaryCall{0: {{Target: "LEFT"}}}, ClaimMayReturn: true,
		},
	}
	fields := VerifySummaryFields(functions, nil)
	for _, name := range []string{"LEFT", "RIGHT"} {
		if fields[name]&(SummaryReturnValue|SummaryReturnExpression|SummaryDependencies) != 0 {
			t.Fatalf("recursive unknown %s fields = %010b", name, fields[name])
		}
	}
}

func TestVerifyRecursiveGrowingReturnWidens(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF FLAG:0"},
			{Source: "RETURNF 0"},
			{Source: "ENDIF"},
			{Source: "RETURNF F()+1"},
		}},
		Calls: map[int][]SummaryCall{3: {{Target: "F"}}}, ClaimMayReturn: true,
	}
	fields := VerifySummaryFields([]SummaryFunction{function}, nil)["F"]
	if fields&(SummaryReturnValue|SummaryReturnExpression|SummaryDependencies) != 0 {
		t.Fatalf("recursive growing return was not widened: %010b", fields)
	}
}

func TestVerifyMutualRecursiveGrowingReturnWidens(t *testing.T) {
	functions := []SummaryFunction{
		{
			Name: "LEFT", Header: "@LEFT",
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "IF FLAG:0"}, {Source: "RETURNF 0"}, {Source: "ENDIF"}, {Source: "RETURNF RIGHT()+1"},
			}},
			Calls: map[int][]SummaryCall{3: {{Target: "RIGHT"}}}, ClaimMayReturn: true,
		},
		{
			Name: "RIGHT", Header: "@RIGHT",
			CFG: graph.CFGCertificate{Nodes: []graph.Node{
				{Source: "IF FLAG:0"}, {Source: "RETURNF 0"}, {Source: "ENDIF"}, {Source: "RETURNF LEFT()+1"},
			}},
			Calls: map[int][]SummaryCall{3: {{Target: "LEFT"}}}, ClaimMayReturn: true,
		},
	}
	fields := VerifySummaryFields(functions, nil)
	for _, name := range []string{"LEFT", "RIGHT"} {
		if fields[name]&(SummaryReturnValue|SummaryReturnExpression|SummaryDependencies) != 0 {
			t.Fatalf("mutual recursive growing return was not widened for %s: %010b", name, fields[name])
		}
	}
}

func TestSummaryStateRecursiveWideningPreservesOtherFacts(t *testing.T) {
	cache := newSummaryExpressionCache()
	currentExpression, _ := cache.parse("ARG")
	nextExpression, _ := cache.parse("ARG + 1")
	next := summaryStateFromFlow(summaryState{
		returnKnown: false, expression: currentExpression, dependencies: []uint64{1},
		effects: 1, writes: 1, mayReturn: true,
	}, summaryDataflowResult{
		returnKnown: false, expression: nextExpression, dependencies: []uint64{2},
		effects: 3, unknown: 4, writes: 2, mayReturn: false,
	}, true)
	if !next.expressionWidened || next.returnWidened || next.returnKnown || next.returnValue.Tracked() || next.expression.valid() || len(next.dependencies) != 0 {
		t.Fatalf("recursive return facts were not widened: %#v", next)
	}
	if next.effects != 3 || next.unknown != 4 || next.writes != 2 || next.mayReturn {
		t.Fatalf("non-return facts were not preserved: %#v", next)
	}
}

func TestSummaryStateRecursiveStableReturnStaysExact(t *testing.T) {
	next := summaryStateFromFlow(summaryState{returnKnown: true, returnValue: Constant(7)}, summaryDataflowResult{
		returnKnown: true, returnValue: Constant(7), mayReturn: true,
	}, true)
	if next.returnWidened || next.expressionWidened || !next.returnKnown || next.returnValue != Constant(7) {
		t.Fatalf("stable recursive return widened: %#v", next)
	}
}

func TestSummaryRecursiveWideningSeparatesReturnValueAndExpression(t *testing.T) {
	cache := newSummaryExpressionCache()
	one, _ := cache.parse("ARG")
	two, _ := cache.parse("ARG+1")
	current := summaryState{returnKnown: true, returnValue: Constant(7), expression: one, dependencies: []uint64{1}}
	next := summaryStateFromFlow(current, summaryDataflowResult{returnKnown: true, returnValue: Constant(7), expression: two, dependencies: []uint64{1}}, true)
	if !next.returnKnown || next.returnValue != Constant(7) || next.returnWidened || !next.expressionWidened || next.expression.valid() {
		t.Fatalf("expression widened stable value: %#v", next)
	}
	next = summaryStateFromFlow(current, summaryDataflowResult{returnKnown: true, returnValue: Constant(8), expression: one, dependencies: []uint64{1}}, true)
	if next.returnKnown || !next.returnWidened || next.expressionWidened || !sameSourceExpr(next.expression, one) {
		t.Fatalf("value widened stable expression: %#v", next)
	}
}

func FuzzVerifySummarySourceDoesNotPanic(f *testing.F) {
	for _, source := range []string{"RETURNF 1", "RETURNF (", "ARG += 1", "CALLFORM %ARG%", "\xff"} {
		f.Add(source)
	}
	f.Fuzz(func(t *testing.T, source string) {
		function := SummaryFunction{
			Name: "F", Header: "@F(ARG)", Declarations: []string{"#DIM REF ARG"},
			Parameters: []string{"ARG"}, RefParameters: []bool{true},
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: source}, {Source: "RETURN"}}},
			ClaimMayReturn: true,
		}
		_ = VerifySummaryFields([]SummaryFunction{function}, nil)
	})
}
