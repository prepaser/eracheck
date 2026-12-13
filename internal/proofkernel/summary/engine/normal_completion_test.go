package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strconv"
	"strings"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/completion"
)

func normalCompletionFixture(name, expression string) SummaryFunction {
	function := normalCompletionFunction(name, nil, []string{"RETURNF " + expression})
	function.Header, function.Parameters, function.ParameterTargets = "@"+name+"(ARG)", []string{"ARG"}, []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ReturnDirective, function.RequestCapability, function.ClaimMayReturn = "#FUNCTION", true, true
	return function
}

func TestNormalCompletionCapabilityIsBoundedAndSourceComplete(t *testing.T) {
	branch := normalCompletionFunction("BRANCH", nil, []string{
		"IF ARG", "RETURNF ARG + 1", "ELSE", "RETURNF ARG + 2", "ENDIF",
	})
	branch.Header, branch.Parameters, branch.ParameterTargets = "@BRANCH(ARG)", []string{"ARG"}, []string{"ARG"}
	branch.RefParameters = []bool{false}
	branch.ReturnDirective, branch.RequestCapability, branch.ClaimMayReturn = "#FUNCTION", true, true
	branchVerification := VerifySummaryClaims([]SummaryFunction{branch}, nil)["BRANCH"]
	if branchVerification.Capability == nil || !branchVerification.Capability.CertifiesNormalCompletion("BRANCH") {
		t.Fatal("safe conditional paths were not certified")
	}
	tests := []struct {
		name, expression string
		want             bool
	}{
		{"safe", "ARG + 1", true},
		{"parameter-divisor", "1 / ARG", false},
		{"array", "A:999", false},
		{"builtin-overflow", "ABS(-9223372036854775807 - 1)", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			function := normalCompletionFixture("F", test.expression)
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
			got := verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F")
			if got != test.want {
				t.Fatalf("normal completion=%v, want %v; fields=%b", got, test.want, verification.Fields)
			}
		})
	}
	stringFunction := normalCompletionFunction("TEXT", []string{"#DIMS ARG"}, []string{`RETURNF "x" * ARG`})
	stringFunction.Header, stringFunction.Parameters, stringFunction.ParameterTargets = "@TEXT(ARG)", []string{"ARG"}, []string{"ARG"}
	stringFunction.RefParameters = []bool{false}
	stringFunction.ReturnDirective, stringFunction.RequestCapability, stringFunction.ClaimMayReturn = "#FUNCTION", true, true
	stringVerification := VerifySummaryClaims([]SummaryFunction{stringFunction}, nil)["TEXT"]
	if stringVerification.Capability != nil && stringVerification.Capability.CertifiesNormalCompletion("TEXT") {
		t.Fatal("string repetition received numeric normal-completion capability")
	}
}

func TestNormalCompletionRejectsMalformedAndForgedCallees(t *testing.T) {
	malformed := normalCompletionFixture("F", "ARG + 1")
	malformed.Header = "@OTHER(ARG)"
	if verification := VerifySummaryClaims([]SummaryFunction{malformed}, nil)["F"]; verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F") {
		t.Fatal("malformed signature received normal-completion capability")
	}
	unknown := SummaryFunction{
		Name: "F", Header: "@F", RequestCapability: true, ClaimMayReturn: true,
		Calls: map[int][]SummaryCall{0: {{Target: "MISSING"}}},
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL MISSING"}, {Source: "RETURN"}}},
	}
	normalCompletionSetSources(&unknown, []string{"CALL MISSING", "RETURN"})
	if verification := VerifySummaryClaims([]SummaryFunction{unknown}, nil)["F"]; verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F") {
		t.Fatal("unknown call received normal-completion capability")
	}
	callee := normalCompletionFixture("CALLEE", "ARG + 1")
	calleeVerification := VerifySummaryClaims([]SummaryFunction{callee}, nil)["CALLEE"]
	caller := SummaryFunction{
		Name: "CALLER", Header: "@CALLER", RequestCapability: true, ClaimMayReturn: true,
		Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}, {Source: "RETURN"}}},
	}
	normalCompletionSetSources(&caller, []string{"CALL CALLEE", "RETURN"})
	forged := VerifySummaryClaims([]SummaryFunction{caller}, map[string]*SummaryCapability{"CALLEE": calleeVerification.Capability})["CALLER"]
	if forged.Capability != nil && forged.Capability.CertifiesNormalCompletion("CALLER") {
		t.Fatal("caller with unauthenticated completion claim was certified")
	}
	callee2 := normalCompletionFixture("ARGCALLEE", "ARG + 1")
	calleeVerification2 := VerifySummaryClaims([]SummaryFunction{callee2}, nil)["ARGCALLEE"]
	for _, source := range []string{"CALL ARGCALLEE", "CALL ARGCALLEE, 1 / ARG"} {
		caller := SummaryFunction{
			Name: "ARGCALLER", Header: "@ARGCALLER(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{false},
			Declarations: []string{"#DIM ARG"}, RequestCapability: true, ClaimMayReturn: true,
			Calls: map[int][]SummaryCall{0: {{Target: "ARGCALLEE"}}},
			CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: source}, {Source: "RETURN"}}},
		}
		normalCompletionSetDeclarations(&caller, []string{"#DIM ARG"})
		normalCompletionSetSources(&caller, []string{source, "RETURN"})
		verification := VerifySummaryClaims([]SummaryFunction{caller}, map[string]*SummaryCapability{"ARGCALLEE": calleeVerification2.Capability})["ARGCALLER"]
		if verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("ARGCALLER") {
			t.Fatalf("invalid callee call %q received completion capability", source)
		}
	}
}

func TestNormalCompletionCertifiesBoundedForLoops(t *testing.T) {
	for _, test := range []struct {
		name, header string
		declarations []string
		body         []string
		want         bool
	}{
		{name: "ascending", header: "FOR I, 0, 3", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: true},
		{name: "descending", header: "FOR I, 3, 0, -1", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: true},
		{name: "opposite step skips body", header: "FOR I, 0, 3, -1", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: true},
		{name: "zero step skips safe body", header: "FOR I, 0, 3, 0", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: true},
		{name: "overflow on final increment", header: "FOR I, 9223372036854775806, 9223372036854775807, 2", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: false},
		{name: "dynamic bound", header: "FOR I, ARG, 3", declarations: []string{"#DIM I"}, body: []string{"IF ARG", "ENDIF"}, want: false},
		{name: "undeclared counter", header: "FOR I, 0, 3", body: []string{"IF ARG", "ENDIF"}, want: false},
		{name: "nested loop", header: "FOR I, 0, 3", declarations: []string{"#DIM I", "#DIM J"}, body: []string{"FOR J, 0, 2", "NEXT"}, want: false},
		{name: "counter mutation", header: "FOR I, 0, 3", declarations: []string{"#DIM I"}, body: []string{"I += 1"}, want: false},
		{name: "unknown call", header: "FOR I, 0, 3", declarations: []string{"#DIM I"}, body: []string{"CALL UNKNOWN"}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := normalCompletionFixture("F", "ARG")
			declarations := append([]string(nil), function.Declarations...)
			declarations = append(declarations, test.declarations...)
			sources := []string{test.header}
			sources = append(sources, test.body...)
			sources = append(sources, "NEXT", "RETURNF ARG")
			normalCompletionSetDeclarations(&function, declarations)
			normalCompletionSetSources(&function, sources)
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
			got := verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F")
			if got != test.want {
				t.Fatalf("normal completion=%v, want %v; fields=%b", got, test.want, verification.Fields)
			}
		})
	}
}

func TestNormalCompletionCapabilityPropagatesThroughBoundedLoopCallee(t *testing.T) {
	callee := normalCompletionFunction("CALLEE", []string{"#DIM I"}, []string{
		"FOR I, 0, 3", "IF 1", "ENDIF", "NEXT", "RETURNF 1",
	})
	caller := SummaryFunction{
		Name: "CALLER", Header: "@CALLER", ReturnDirective: "#FUNCTION",
		RequestCapability: true, ClaimMayReturn: true,
		Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}},
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}, {Source: "RETURNF 1"}}},
	}
	normalCompletionSetSources(&caller, []string{"CALL CALLEE", "RETURNF 1"})
	verified := VerifySummaryClaims([]SummaryFunction{caller, callee}, nil)
	for _, name := range []string{"CALLEE", "CALLER"} {
		capability := verified[name].Capability
		if capability == nil || !capability.CertifiesNormalCompletion(name) {
			t.Fatalf("%s did not receive normal-completion capability: fields=%b", name, verified[name].Fields)
		}
	}
}

func TestNormalCompletionIsBoundToExactCallInputs(t *testing.T) {
	function := normalCompletionParameterBoundFunction("BOUNDED", "ARG")
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["BOUNDED"]
	if verification.Capability == nil || verification.Capability.CertifiesNormalCompletion("BOUNDED") {
		t.Fatal("parameter-bounded function received an unconditional completion capability")
	}
	bundle := SummaryCallCapability{Capability: verification.Capability, Revision: SummaryFunctionRevision(function)}
	for _, test := range []struct {
		name string
		args []value2.Value
		want bool
	}{
		{"finite", []value2.Value{Constant(3)}, true},
		{"empty", []value2.Value{Constant(-1)}, true},
		{"overflow", []value2.Value{Constant(maxInt())}, false},
		{"interval", []value2.Value{Interval(0, 3)}, false},
		{"wrong type", []value2.Value{String("3")}, false},
		{"missing", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := bundle.certifiesNormalCompletionFor("BOUNDED", test.args)
			if got != test.want {
				capability := verification.Capability
				direct := capability.completionPlan != nil && capability.completionPlan.Certifies(test.args)
				t.Fatalf("call-specific completion = %v, want %v; fields=%b valid=%v revision=%v plan=%#v", got, test.want,
					verification.Fields, capability.Valid(), capability.ValidForRevision(bundle.Revision),
					struct {
						Direct bool
						Plan   *completion.Plan
					}{direct, capability.completionPlan})
			}
		})
	}
	forged := *bundle.Capability
	if forged.completionPlan == nil {
		t.Fatal("call-specific plan was not attached to the capability")
	}
	alternate := normalCompletionParameterBoundFunction("BOUNDED", "ARG + 1")
	alternateVerification := VerifySummaryClaims([]SummaryFunction{alternate}, nil)["BOUNDED"]
	if alternateVerification.Capability == nil || alternateVerification.Capability.completionPlan == nil {
		t.Fatal("alternate plan was not created")
	}
	forged.completionPlan = alternateVerification.Capability.completionPlan
	if forged.Valid() {
		t.Fatal("mutated call-bound plan remained authenticated")
	}
}

func TestNormalCompletionCallInputsUseOnlyExplicitConstantDefaults(t *testing.T) {
	function := normalCompletionParameterBoundFunction("DEFAULTED", "ARG")
	function.Header = "@DEFAULTED(ARG=2)"
	function.ParameterDefaults = []string{"2"}
	function.ParameterOptional = []bool{true}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["DEFAULTED"]
	if verification.Capability == nil || !verification.Capability.certifiesNormalCompletionFor("DEFAULTED", nil) {
		var plan *completion.Plan
		direct := false
		if verification.Capability != nil {
			plan = verification.Capability.completionPlan
			direct = plan != nil && plan.Certifies(nil)
		}
		t.Fatalf("explicit constant default did not bind the omitted argument: fields=%b direct=%v plan=%#v", verification.Fields, direct, plan)
	}

	function.ParameterDefaults = []string{""}
	function.ParameterOptional = []bool{true}
	function.Header = "@DEFAULTED(ARG)"
	verification = VerifySummaryClaims([]SummaryFunction{function}, nil)["DEFAULTED"]
	if verification.Capability != nil && verification.Capability.certifiesNormalCompletionFor("DEFAULTED", nil) {
		t.Fatal("optional parameter without a source default was accepted")
	}
}

func TestNormalCompletionBindsBareFormalToSlotZero(t *testing.T) {
	function := normalCompletionParameterBoundFunction("SLOTS", "ARG")
	function.Header = "@SLOTS(ARG:0, ARG:1)"
	function.Parameters = []string{"ARG", "ARG"}
	function.ParameterTargets = []string{"ARG:0", "ARG:1"}
	function.RefParameters = []bool{false, false}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["SLOTS"].Capability
	if capability == nil || !capability.certifiesNormalCompletionFor("SLOTS", []value2.Value{Constant(3), Constant(maxInt())}) {
		t.Fatal("slot one replaced the finite slot-zero bound")
	}
	if capability.certifiesNormalCompletionFor("SLOTS", []value2.Value{Constant(maxInt()), Constant(1)}) {
		t.Fatal("slot one hid slot-zero loop overflow")
	}
}

func TestNormalCompletionRejectsFormalUsedAsFORCounter(t *testing.T) {
	function := normalCompletionParameterBoundFunction("ALIAS", "ARG")
	function.CFG.Nodes[0].Source = "FOR ARG, " + strconv.Itoa(maxInt()-2) + ", ARG + 1, 3"
	normalCompletionSetSources(&function, []string{function.CFG.Nodes[0].Source, "NEXT", "RETURNF 1"})
	if normalCompletionLocalScalar(function, "ARG") {
		t.Fatal("formal parameter was accepted as a private loop counter")
	}
	if plan := makeNormalCompletionBoundPlan(normalizeSummaryParameterMetadata(function)); plan != nil {
		t.Fatal("call-specific plan accepted a FOR counter aliasing its formal bound")
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["ALIAS"]
	if verification.Capability != nil && (verification.Capability.CertifiesNormalCompletion("ALIAS") ||
		verification.Capability.certifiesNormalCompletionFor("ALIAS", []value2.Value{Constant(0)})) {
		t.Fatal("formal counter alias received a normal-completion capability")
	}
}

func TestNormalCompletionAcceptsSourceBoundConstantLoopBounds(t *testing.T) {
	function := normalCompletionFunction("CONSTANT", []string{"#DIM I", "#DIM CONST LIMIT = 3"}, []string{
		"FOR I, 0, LIMIT", "NEXT", "RETURNF 1",
	})
	function.ReturnDirective = "#FUNCTION"
	function.RequestCapability, function.ClaimMayReturn = true, true
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["CONSTANT"]
	if verification.Capability == nil || !verification.Capability.CertifiesNormalCompletion("CONSTANT") {
		t.Fatal("source-authenticated constant bound did not certify normal completion")
	}
	global := normalCompletionFunction("GLOBAL_CONSTANT", []string{"#DIM I"}, []string{
		"FOR I, 0, LIMIT", "NEXT", "RETURNF 1",
	})
	global.ReturnDirective = "#FUNCTION"
	global.RequestCapability, global.ClaimMayReturn = true, true
	constSource := "#DIM CONST LIMIT = 3"
	global.GlobalDeclarations = []proofsource.GlobalDeclaration{{
		Identity: "vars.erh:1", Source: constSource, SHA256: proofsource.TextDigest(constSource),
	}}
	verification = VerifySummaryClaims([]SummaryFunction{global}, nil)["GLOBAL_CONSTANT"]
	if verification.Capability == nil || !verification.Capability.CertifiesNormalCompletion("GLOBAL_CONSTANT") {
		t.Fatal("source-authenticated global constant bound did not certify normal completion")
	}
	global.GlobalDeclarations[0].SHA256 = strings.Repeat("0", 64)
	verification = VerifySummaryClaims([]SummaryFunction{global}, nil)["GLOBAL_CONSTANT"]
	if verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("GLOBAL_CONSTANT") {
		t.Fatal("tampered global constant evidence certified normal completion")
	}
}

func TestNormalCompletionRespectsExactVariableNames(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	function := normalCompletionFunction("F", []string{
		"#DIM I", "#DIM CONST limit = 9223372036854775806",
	}, []string{
		"FOR I, 9223372036854775806, LIMIT, 2", "NEXT", "RETURNF 0",
	})
	function.NamePolicy = policy
	global := "#DIM CONST LIMIT = 9223372036854775807"
	function.GlobalDeclarations = []proofsource.GlobalDeclaration{{
		Identity: "globals.erh:1", Source: global, SHA256: proofsource.TextDigest(global),
	}}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if verification.Capability != nil && verification.Capability.CertifiesNormalCompletion("F") {
		t.Fatal("exactly distinct local and global constants were folded together")
	}
}

func TestNormalCompletionIgnoresUnauthenticatedLocalConstantClaims(t *testing.T) {
	function := normalCompletionFunction("FORGED_CONSTANT", []string{"#DIM I"}, []string{
		"FOR I, 0, LIMIT", "NEXT", "RETURNF 1",
	})
	function.Declarations = append(function.Declarations, "#DIM CONST LIMIT = 3")
	function.ReturnDirective = "#FUNCTION"
	plan := makeNormalCompletionBoundPlan(function)
	if plan != nil {
		t.Fatal("raw declaration claim authorized an unbounded FOR loop")
	}
}

func normalCompletionParameterBoundFunction(name, bound string) SummaryFunction {
	function := normalCompletionFunction(name, []string{"#DIM I"}, []string{
		"FOR I, 0, " + bound + ", 2", "NEXT", "RETURNF 1",
	})
	function.Header = "@" + name + "(ARG)"
	function.Parameters = []string{"ARG"}
	function.ParameterTargets = []string{"ARG"}
	function.RefParameters = []bool{false}
	function.ReturnDirective = "#FUNCTION"
	function.RequestCapability = true
	function.ClaimMayReturn = true
	function.ClaimEffects = summaryEffectEngine
	return function
}

func normalCompletionFunction(name string, declarations, sources []string) SummaryFunction {
	function := SummaryFunction{
		Name: name, Header: "@" + name, DefinitionIdentity: "/fixture/" + strings.ToLower(name) + ".erb:1", ReturnDirective: "#FUNCTION",
		RequestCapability: true, ClaimMayReturn: true, Declarations: declarations,
		CFG: graph.CFGCertificate{Nodes: make([]graph.Node, len(sources))},
	}
	normalCompletionSetSources(&function, sources)
	return function
}

func normalCompletionSetDeclarations(function *SummaryFunction, declarations []string) {
	function.Declarations = append([]string(nil), declarations...)
	normalCompletionSetSources(function, normalCompletionSources(function))
}

func normalCompletionSources(function *SummaryFunction) []string {
	if len(function.SourceLines) == 0 {
		return nil
	}
	var sources []string
	for _, line := range function.SourceLines {
		command, _ := sourceCommand(strings.TrimSpace(line.Source))
		if command == "" || strings.HasPrefix(strings.TrimSpace(line.Source), ";") || strings.HasPrefix(command, "#") {
			continue
		}
		sources = append(sources, line.Source)
	}
	return sources
}

func normalCompletionSetSources(function *SummaryFunction, sources []string) {
	if function.DefinitionIdentity == "" {
		function.DefinitionIdentity = "/fixture/" + strings.ToLower(function.Name) + ".erb:1"
	}
	path, headerLine, ok := summarySourceIdentityLocation(function.DefinitionIdentity)
	if !ok {
		return
	}
	function.SourceLines = nil
	line := headerLine
	appendLine := func(source string) {
		line++
		index := len(function.SourceLines)
		function.SourceLines = append(function.SourceLines, proofsource.FunctionLine{
			Index: index, Identity: path + ":" + strconv.Itoa(line), EndLine: line,
			Source: source, SHA256: proofsource.TextDigest(source), Active: true,
		})
	}
	for _, declaration := range function.Declarations {
		appendLine(declaration)
	}
	function.CFG.Nodes = make([]graph.Node, len(sources))
	for index, source := range sources {
		appendLine(source)
		function.CFG.Nodes[index] = graph.Node{Source: source}
	}
	function.SourceLineCount = len(function.SourceLines)
	function.DefinitionEndLine = line
	function.CFG.Profile = function.Profile
}

func TestNormalCompletionRequiresAuthenticatedGlobalConstant(t *testing.T) {
	f := normalCompletionFunction("F", []string{"#DIM I"}, []string{"FOR I, 0, LIMIT, 2", "NEXT", "RETURNF 1"})
	f.ReturnDirective, f.RequestCapability, f.ClaimMayReturn, f.RequireSourceDeclarations = "#FUNCTION", true, true, true
	actual := "#DIM CONST LIMIT = 9223372036854775807"
	reader := declarationCatalogReader{paths: []string{"other.erh"}, files: [][]proofsource.Line{{{ID: 1, Line: 1, Text: actual, Active: true}}}}
	f.Context = graph.NewContext(proofsource.CompileDeclarations(reader))
	forged := "#DIM CONST LIMIT = 3"
	f.GlobalDeclarations = []proofsource.GlobalDeclaration{{Identity: "other.erh:1", Source: forged, SHA256: proofsource.TextDigest(forged)}}
	v := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
	if v.Capability != nil && v.Capability.CertifiesNormalCompletion("F") {
		t.Fatal("unauthenticated constant certified completion")
	}
	actual = "#DIM CONST LIMIT = 3"
	reader.files[0][0].Text = actual
	f.Context = graph.NewContext(proofsource.CompileDeclarations(reader))
	d := proofsource.GlobalDeclaration{Identity: "other.erh:1", Source: actual, SHA256: proofsource.TextDigest(actual)}
	a, ok := f.Context.SourceCatalog().IssueGlobalDeclaration(d)
	if !ok {
		t.Fatal("failed to issue global authority")
	}
	d.SourceAuthority = &a
	f.GlobalDeclarations = []proofsource.GlobalDeclaration{d}
	v = VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
	if v.Capability == nil || !v.Capability.CertifiesNormalCompletion("F") {
		t.Fatal("authenticated constant rejected")
	}
}

func TestNormalCompletionRejectsUnwritableAssignment(t *testing.T) {
	for _, tc := range []struct {
		declarations []string
		assignment   string
	}{
		{[]string{"#DIM CONST C = 3"}, "C = 1"},
		{nil, "1 = 1"},
	} {
		f := normalCompletionFunction("F", tc.declarations, []string{tc.assignment, "RETURNF 1"})
		f.ReturnDirective, f.RequestCapability, f.ClaimMayReturn = "#FUNCTION", true, true
		v := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
		if v.Capability != nil && v.Capability.CertifiesNormalCompletion("F") {
			t.Fatalf("%s certified completion", tc.assignment)
		}
	}
}

func TestNormalCompletionCompoundAssignment(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"ARG /= 0", false},
		{"ARG %= 0", false},
		{"ARG /= -1", false},
		{"ARG %= -1", false},
		{"ARG /= ARG", false},
		{"ARG /= 1", true},
		{"ARG /= -2", true},
		{"ARG /= (3 - 1)", true},
		{"ARG %= 2", true},
		{"ARG += 1", true},
		{"ARG *= 2", true},
		{"ARG &= 3", true},
		{"ARG <<= 63", true},
		{"ARG >>= -1", true},
		{"ARG = 1 / 0", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			rows := []proofsource.Line{
				{ID: 1, Line: 1, EndLine: 1, Text: "@F(ARG)", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
				{ID: 3, Line: 3, EndLine: 3, Text: test.source, Active: true},
				{ID: 4, Line: 4, EndLine: 4, Text: "RETURNF 1", Active: true},
			}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": rows}}
			catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			function := testSummaryFunction("MAIN.ERB", rows, "F")
			function.Context, function.RequireSourceDeclarations = catalog, true
			function.ReturnDirective, function.RefParameters, function.RequestCapability, function.ClaimMayReturn = "#FUNCTION", []bool{false}, true, true
			function.CFG.Nodes = []graph.Node{{Source: test.source}, {Source: "RETURNF 1"}}
			function.ClaimReturn = Constant(1)
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
			if verification.Capability == nil {
				t.Fatal("missing summary capability")
			}
			bundle := SummaryCallCapability{Capability: verification.Capability, Revision: verification.Capability.SourceRevision()}
			if got := bundle.CertifiesNormalCompletion("F"); got != test.want {
				t.Fatalf("normal completion = %v, want %v", got, test.want)
			}
			if !test.want && bundle.certifiesNormalCompletionFor("F", []value2.Value{Constant(minInt())}) {
				t.Fatal("minimum integer certified completion")
			}
			if (test.source == "ARG /= 0" || test.source == "ARG %= 0") && verification.Fields&SummaryReturnValue != 0 {
				t.Fatal("definite assignment fault certified a return value")
			}
			certificate := expr.ExprCertificate{
				Nodes: []expr.ExprNode{{},
					{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)},
					{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1},
					{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)},
					{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_D", Value: Constant(0), Auth: "state", Present: true},
					{Kind: expr.ExprBinary, Symbol: "/", Left: 3, Right: 4},
					{Kind: expr.ExprBinary, Symbol: "+", Left: 2, Right: 5},
				},
				Root: 6, Args: []uint32{1}, Source: "F(1)+1/USER_D",
				Facts: factMap{"USER_D": {Value: Constant(0), Auth: "state"}}, Summaries: completionSummaryProofs{"F": bundle},
			}
			if got := expr.HasZeroDivision(certificate); got != test.want {
				t.Fatalf("outer division = %v, want %v", got, test.want)
			}
			if test.want {
				stale := bundle
				stale.Revision.SHA256 = proofsource.TextDigest("ARG /= 0")
				certificate.Summaries = completionSummaryProofs{"F": stale}
				if stale.CertifiesNormalCompletion("F") || expr.HasZeroDivision(certificate) {
					t.Fatal("stale capability certified completion")
				}
				function.CFG.Nodes[0].Source = "ARG /= 0"
				forged := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
				if forged != nil && forged.CertifiesNormalCompletion("F") {
					t.Fatal("source-mismatched assignment certified completion")
				}
			}
		})
	}
}

func TestNormalCompletionCompoundAssignmentWithBoundedLoop(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"VALUE /= 0", false},
		{"VALUE %= 0", false},
		{"VALUE /= -1", false},
		{"VALUE /= 1", true},
		{"VALUE += 1", true},
	} {
		t.Run(test.source, func(t *testing.T) {
			function := normalCompletionParameterBoundFunction("BOUNDED", "ARG")
			function.Header = "@BOUNDED(ARG, VALUE)"
			function.Parameters = []string{"ARG", "VALUE"}
			function.ParameterTargets = []string{"ARG", "VALUE"}
			function.RefParameters = []bool{false, false}
			function.Declarations = append(function.Declarations, "#DIM VALUE")
			normalCompletionSetSources(&function, []string{"FOR I, 0, ARG, 2", test.source, "NEXT", "RETURNF 1"})
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["BOUNDED"]
			got := verification.Capability != nil && verification.Capability.certifiesNormalCompletionFor("BOUNDED", []value2.Value{Constant(2), Constant(minInt())})
			if got != test.want {
				t.Fatalf("bound completion = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSummaryCompoundAssignmentFault(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"ARG /= 0", true},
		{"ARG %= 0", true},
		{"ARG /= (2 - 2)", true},
		{"ARG /= -1", false},
		{"ARG /= 1", false},
		{"ARG += 0", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			assignment, ok := compileSummarySourceAssignment(test.source, newSummaryExpressionCache())
			if !ok || !assignment.valid {
				t.Fatal("assignment did not parse")
			}
			op := summaryOperation{assignment: summaryAssignmentOp{
				target: assignment.target.expression, value: assignment.value, operator: assignment.operator, valid: true,
			}}
			if got := summaryOperationFault(op, nil, SummaryFunction{}, nil); got != test.want {
				t.Fatalf("fault = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRiskCoverageNormalCompletionDeclarationAndConstantGuards(t *testing.T) {
	valid, ok := normalCompletionDeclarationWithPolicy("#DIM DYNAMIC ARG", defaultNamePolicy(), value2.EngineCommon, policy2.SyntaxPolicy{})
	if !ok || valid.name != "ARG" || valid.kind != value2.IntegerValue || valid.global || valid.constant {
		t.Fatalf("valid declaration = %#v/%v", valid, ok)
	}
	ref, ok := normalCompletionDeclarationWithPolicy("#DIM REF ARG", defaultNamePolicy(), value2.EngineCommon, policy2.SyntaxPolicy{})
	if !ok || !ref.ref || ref.name != "ARG" {
		t.Fatalf("valid REF declaration = %#v/%v", ref, ok)
	}
	for _, source := range []string{
		"#DIM DYNAMIC DYNAMIC ARG",
		"#DIM DYNAMIC 1ARG",
	} {
		if _, ok := normalCompletionDeclarationWithPolicy(source, defaultNamePolicy(), value2.EngineCommon, policy2.SyntaxPolicy{}); ok {
			t.Fatalf("invalid declaration accepted: %q", source)
		}
	}
	for _, declaration := range []struct {
		source                  string
		kind                    value2.ValueKind
		global, constant, array bool
	}{
		{source: "#DIM CONST ARG", kind: value2.IntegerValue, constant: true},
		{source: "#DIM GLOBAL ARG", kind: value2.IntegerValue, global: true},
		{source: "#DIM DYNAMIC ARG, 2", kind: value2.IntegerValue, array: true},
		{source: "#DIMS DYNAMIC ARG", kind: value2.StringValue},
	} {
		info, ok := normalCompletionDeclarationWithPolicy(declaration.source, defaultNamePolicy(), value2.EngineCommon, policy2.SyntaxPolicy{})
		if !ok || info.kind != declaration.kind || info.global != declaration.global || info.constant != declaration.constant || info.array != declaration.array {
			t.Fatalf("declaration flags %q = %#v/%v", declaration.source, info, ok)
		}
	}
	refFunction := normalCompletionFunction("REF", []string{"#DIM REF ARG", "#DIM I"}, []string{
		"FOR I, 0, ARG, 1", "NEXT", "RETURNF 1",
	})
	refFunction.Header = "@REF(ARG)"
	refFunction.Parameters = []string{"ARG"}
	refFunction.ParameterTargets = []string{"ARG"}
	refFunction.RefParameters = []bool{true}
	if makeNormalCompletionBoundPlan(refFunction) != nil {
		t.Fatal("REF formal acquired a normal-completion bound plan")
	}
	if name, value, ok := normalCompletionConstantDeclarationWithPolicy("#DIM CONST LIMIT = 3", defaultNamePolicy()); !ok || name != "LIMIT" || value != 3 {
		t.Fatalf("constant declaration = %q/%d/%v", name, value, ok)
	}
	for _, source := range []string{"#DIMS CONST LIMIT = \"3\"", "#DIM CONST LIMIT", "#DIM CONST 1LIMIT = 3"} {
		if _, _, ok := normalCompletionConstantDeclarationWithPolicy(source, defaultNamePolicy()); ok {
			t.Fatalf("invalid constant declaration accepted: %q", source)
		}
	}
}

type completionSummaryProofs map[string]SummaryCallCapability

func (m completionSummaryProofs) LookupSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	bundle, ok := m[name]
	if !ok || !bundle.ValidRevision() {
		return evidence.SummaryCallProof{}, false
	}
	proof := bundle.CallProof()
	return proof, proof.Valid()
}
