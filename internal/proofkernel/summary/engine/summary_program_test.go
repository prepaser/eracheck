package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryAssignmentTypeClassification(t *testing.T) {
	exact := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold, Configured: true}
	tests := []struct {
		name          string
		function      SummaryFunction
		assignment    string
		wantRawString bool
	}{
		{"local string", SummaryFunction{Declarations: []string{"#DIMS USER_X"}}, "USER_X = 1", true},
		{"local numeric shadows global string", SummaryFunction{Declarations: []string{"#DIM USER_X"}, GlobalDeclarations: []proofsource.GlobalDeclaration{{Source: "#DIMS USER_X"}}}, "USER_X = 1", false},
		{"duplicate local falls back to global", SummaryFunction{Declarations: []string{"#DIM USER_X", "#DIMS USER_X"}, GlobalDeclarations: []proofsource.GlobalDeclaration{{Source: "#DIMS USER_X"}}}, "USER_X = 1", true},
		{"duplicate global is unknown", SummaryFunction{GlobalDeclarations: []proofsource.GlobalDeclaration{{Source: "#DIMS USER_X"}, {Source: "#DIMS USER_X"}}}, "USER_X = 1", false},
		{"system string", SummaryFunction{}, "ARGS = 1", true},
		{"folded local name", SummaryFunction{Declarations: []string{"#DIMS USER_X"}}, "user_x = 1", true},
		{"exact local name", SummaryFunction{NamePolicy: exact, Declarations: []string{"#DIMS USER_X"}}, "user_x = 1", false},
		{"modern lowercase dims", SummaryFunction{Profile: value.EngineEmueraEM, Declarations: []string{"#dims USER_X"}}, "USER_X = 1", false},
		{"legacy lowercase dims", SummaryFunction{Profile: value.EngineEmuera1824, Declarations: []string{"#dims USER_X"}}, "USER_X = 1", true},
		{"common lowercase dims", SummaryFunction{Profile: value.EngineCommon, Declarations: []string{"#dims USER_X"}}, "USER_X = 1", true},
		{"case-sensitive modern lowercase dim", SummaryFunction{Profile: value.EngineEmueraEM, SyntaxPolicy: policy.SyntaxPolicy{CaseSensitive: true, Configured: true}, Declarations: []string{"#dim USER_X"}}, "USER_X = 1", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.function.CFG.Nodes = []graph.Node{{Source: test.assignment}}
			program := compileSummaryProgram(test.function, nil, newSummaryExpressionCache())
			if !program.operations[0].assignment.valid || program.operations[0].assignment.rawString != test.wantRawString {
				t.Fatalf("assignment = %#v, want raw string %v", program.operations[0].assignment, test.wantRawString)
			}
		})
	}
}

func TestSummaryMixedDeclarationRetainsPossibleAssignmentEffects(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F", Profile: value.EngineCommon,
		Declarations: []string{"#dims USER_X"},
		CFG:          graph.CFGCertificate{Nodes: []graph.Node{{Source: `USER_X = MAP_SET("m", "k", "v")`}}},
	}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
	if !program.operations[0].assignment.rawString || (program.effects|program.unknown)&summaryEffectMap == 0 {
		t.Fatalf("mixed declaration lost a possible numeric assignment effect: %#v", program)
	}
}

func TestSummaryPlainStringDoesNotCallLiteral(t *testing.T) {
	for _, tc := range []struct {
		function SummaryFunction
		target   string
	}{
		{SummaryFunction{Declarations: []string{"#DIMS USER_X"}}, "USER_X"},
		{SummaryFunction{GlobalDeclarations: []proofsource.GlobalDeclaration{{Source: "#DIMS USER_X"}}}, "USER_X"},
		{SummaryFunction{}, "LOCALS"},
	} {
		tc.function.Name, tc.function.Header, tc.function.Profile = "F", "@F", value.EngineCommon
		tc.function.CFG.Nodes = []graph.Node{{Source: tc.target + ` = MAP_SET("m", "k", "v")`}}
		program := compileSummaryProgram(tc.function, nil, newSummaryExpressionCache())
		if !program.operations[0].assignment.rawString || (program.effects|program.unknown)&summaryEffectMap != 0 {
			t.Fatalf("%s literal gained call effects: %#v", tc.target, program)
		}
	}
}

func TestSummaryEffectiveDeclarationCommand(t *testing.T) {
	for _, test := range []struct {
		source  string
		profile value.EngineProfile
		syntax  policy.SyntaxPolicy
		command string
		known   bool
	}{
		{"#DIMS X", value.EngineCommon, policy.SyntaxPolicy{}, "#DIMS", true},
		{"#dims X", value.EngineEmueraEM, policy.SyntaxPolicy{}, "#DIM", true},
		{"#dims X", value.EngineEmuera1824, policy.SyntaxPolicy{}, "#DIMS", true},
		{"#dims X", value.EngineCommon, policy.SyntaxPolicy{}, "#DIMS", false},
		{"#dim X", value.EngineCommon, policy.SyntaxPolicy{}, "#DIM", false},
		{"#dim X", value.EngineEmueraEM, policy.SyntaxPolicy{Configured: true, CaseSensitive: true}, "#DIM", false},
		{"#dims X", value.EngineEmuera1824, policy.SyntaxPolicy{Configured: true, CommandCaseSensitive: true}, "#DIMS", false},
		{"#dimſ X", value.EngineEmueraEM, policy.SyntaxPolicy{}, "#DIMS", false},
		{"#dimſ X", value.EngineEmuera1824, policy.SyntaxPolicy{}, "#DIMS", false},
	} {
		command, _, known := summaryEffectiveDeclarationCommand(test.source, test.profile, test.syntax)
		if command != test.command || known != test.known {
			t.Errorf("%q profile %d = %q, %v; want %q, %v", test.source, test.profile, command, known, test.command, test.known)
		}
	}
}

func TestSummaryDeadTailEffects(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "RETURN"}, {Source: `RESULT = MAP_SET("m", "k", "v")`}, {Source: "CALL UNKNOWN"},
	}}}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
	if program.effects&^summaryEffectEngine != 0 || program.unknown != 0 || program.writes != 0 || len(program.footprint) != 0 {
		t.Fatalf("unreachable effects escaped: %#v", program)
	}
}

func TestSummaryLiteralFalseIfDoesNotContributeEffects(t *testing.T) {
	function := SummaryFunction{Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF 0"}, {Source: `RESULT = MAP_SET("m", "k", "v")`}, {Source: "ENDIF"}, {Source: "RETURN"},
	}}}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
	if program.live[1] || program.effects&summaryEffectMap != 0 {
		t.Fatalf("literal false branch remained live: live=%v effects=%#x", program.live, program.effects)
	}
}

func TestSummaryNestedResourceEffects(t *testing.T) {
	for _, source := range []string{`X = MAP_SET("m", "k", "v")`, `X = 1 + MAP_SET("m", "k", "v")`, `RETURNF 1 + MAP_SET("m", "k", "v")`} {
		function := SummaryFunction{Name: "F", Header: "@F", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}}}
		program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
		if (program.effects|program.unknown)&summaryEffectMap == 0 {
			t.Fatalf("resource effect omitted: %s", source)
		}
	}
}

func TestSummaryExpressionEffectsRespectConstantShortCircuit(t *testing.T) {
	tests := []struct {
		name, source string
		wantEffect   bool
	}{
		{"and skipped", `X = 0 && MAP_SET("m", "k", "v")`, false},
		{"and taken", `X = 1 && MAP_SET("m", "k", "v")`, true},
		{"or skipped", `X = 1 || MAP_SET("m", "k", "v")`, false},
		{"or taken", `X = 0 || MAP_SET("m", "k", "v")`, true},
		{"conditional skipped", `X = 0 ? MAP_SET("m", "k", "v") # 1`, false},
		{"conditional taken", `X = 1 ? MAP_SET("m", "k", "v") # 1`, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{Name: "F", Header: "@F", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: test.source}}}}
			program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
			if !program.operations[0].assignment.valid {
				t.Fatal("fixture must be a valid assignment")
			}
			if (program.effects&summaryEffectMap != 0) != test.wantEffect {
				t.Fatalf("map effect = %#x, want present=%v", program.effects, test.wantEffect)
			}
		})
	}
}

func TestSummaryCalleeEffectsRespectConstantShortCircuit(t *testing.T) {
	callee := map[string]summaryState{"CALLEE": {effects: summaryEffectMap}}
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{"dead", `X = 0 && CALLEE()`, false},
		{"live", `X = 1 && CALLEE()`, true},
		{"same target mixed", `X = 0 && CALLEE() || CALLEE()`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: test.source}}}}
			program := compileSummaryProgram(function, callee, newSummaryExpressionCache())
			effects, _, _, _ := summarySourceFacts(program, callee)
			if (effects&summaryEffectMap != 0) != test.want {
				t.Fatalf("callee effect = %#x, want present=%v; calls=%#v", effects, test.want, program.calls)
			}
		})
	}
}

func TestSummaryStaticCallFamilies(t *testing.T) {
	for _, command := range []string{"CALL", "CALLF", "JUMP", "TRYCALL", "TRYJUMP"} {
		function := SummaryFunction{Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: command + " CALLEE, 1"}}}}
		program := compileSummaryProgram(function, map[string]summaryState{"CALLEE": {}}, newSummaryExpressionCache())
		calls := program.calls[0]
		if len(calls) != 1 || calls[0].Target != "CALLEE" || calls[0].Optional != (command == "TRYCALL" || command == "TRYJUMP") || calls[0].Tail != (command == "JUMP" || command == "TRYJUMP") {
			t.Fatalf("%s calls = %#v", command, calls)
		}
	}
	if summaryDirectCallCommand("TRYCALLF") {
		t.Fatal("unregistered TRYCALLF acquired executable semantics")
	}
}

func TestSummaryOptionalMethodCallProfile(t *testing.T) {
	for _, test := range []struct {
		profile    value.EngineProfile
		registered bool
	}{
		{value.EngineEmueraEM, true},
		{value.EngineEmuera1824, false},
		{value.EngineCommon, false},
	} {
		node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: "TRYCALLF CALLEE,1"}, policy.NamePolicy{}, policy.SyntaxPolicy{}, test.profile)
		if (node.Target == "CALLEE") != test.registered {
			t.Fatalf("profile %v: target %q", test.profile, node.Target)
		}
		function := SummaryFunction{Name: "F", Header: "@F", Profile: test.profile, CFG: graph.CFGCertificate{Nodes: []graph.Node{node}}}
		program := compileSummaryProgram(function, map[string]summaryState{"CALLEE": {}}, newSummaryExpressionCache())
		calls := program.calls[0]
		if test.registered {
			if len(calls) != 1 || calls[0].Target != "CALLEE" || !calls[0].Optional || calls[0].Tail {
				t.Fatalf("profile %v: calls %#v", test.profile, calls)
			}
		} else if len(calls) != 0 {
			t.Fatalf("profile %v: unsupported call was certified: %#v", test.profile, calls)
		}
	}
}

func TestOptionalMethodNonReturnRequiresSupportedProfile(t *testing.T) {
	for _, test := range []struct {
		profile value.EngineProfile
		want    bool
	}{
		{value.EngineEmueraEM, true}, {value.EngineEmuera1824, false}, {value.EngineCommon, false},
	} {
		node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: "TRYCALLF STOP"}, policy.NamePolicy{}, policy.SyntaxPolicy{}, test.profile)
		got := sourceNonReturningWithAvailability(node, map[string]bool{"STOP": true}, map[string]bool{"STOP": true}, nil, defaultNamePolicy(), defaultSyntaxPolicy(), test.profile)
		if got != test.want {
			t.Fatalf("profile %v non-return=%v want=%v", test.profile, got, test.want)
		}
	}
}

func TestSummaryOptionalMethodCallRequiresAvailability(t *testing.T) {
	for _, present := range []bool{false, true} {
		node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: "TRYCALLF CALLEE,1"}, policy.NamePolicy{}, policy.SyntaxPolicy{}, value.EngineEmueraEM)
		available := map[string]bool{}
		if present {
			available["CALLEE"] = true
		}
		function := SummaryFunction{Name: "F", Header: "@F", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{node}, Available: available}}
		states := map[string]summaryState{"CALLEE": {mayReturn: false}}
		program := compileSummaryProgram(function, states, newSummaryExpressionCache())
		calls := program.calls[0]
		if len(calls) != 1 || calls[0].DefinitelyPresent != present {
			t.Fatalf("present=%v calls=%#v", present, calls)
		}
		result := make([]bool, 1)
		setSummaryNonReturning(function, program.calls, states, result, program)
		if result[0] != present {
			t.Fatalf("present=%v non-return=%v", present, result[0])
		}
	}
}

func TestMandatoryCallFamilyNonReturn(t *testing.T) {
	for _, command := range []string{"CALL", "CALLF", "CALLFORM", "CALLFORMF", "TRYCALL", "TRYJUMP"} {
		node := graph.Node{Command: command, Source: command + " STOP"}
		node.SetOperand("STOP")
		want := command == "CALL" || command == "CALLF" || command == "CALLFORM" || command == "CALLFORMF"
		if sourceNonReturning(node, map[string]bool{"STOP": true}) != want {
			t.Fatalf("%s non-return differs", command)
		}
	}
}

func TestExpressionNonReturnRequiresMandatoryArguments(t *testing.T) {
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"RETURNF GCLEAR(-1, STOP())", false},
		{"RETURNF GCLEAR(0, STOP())", true},
		{"RETURNF GCLEAR(ARG, STOP())", false},
		{"RETURNF ARG && STOP()", false},
		{"RETURNF 1 && STOP()", true},
		{"RETURNF 0 && STOP()", false},
		{"RETURNF ARG !& STOP()", false},
	} {
		node := graph.AuthenticateNode(graph.Node{Command: "RETURNF", Source: test.source}, defaultNamePolicy())
		if got := sourceNonReturning(node, map[string]bool{"STOP": true}); got != test.want {
			t.Errorf("%s non-return = %v, want %v", test.source, got, test.want)
		}
	}
}

func TestCompileSummaryProgramDistinguishesArrayAndColonCall(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", Parameters: []string{"ARG"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "RETURNF G:1 + CALLEE:ARG"},
		}},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("global.erh:1", "#DIM G,2"),
		},
	}
	states := map[string]summaryState{"CALLEE": {}, "G": {}}
	program := compileSummaryProgram(function, states, newSummaryExpressionCache())
	if len(program.calls[0]) != 1 || program.calls[0][0].Target != "CALLEE" {
		t.Fatalf("source calls = %#v", program.calls)
	}
}

func TestCompileSummaryProgramRecordsRefMutation(t *testing.T) {
	function := SummaryFunction{
		Name: "MUTATE", Parameters: []string{"REFARG", "VALUE"}, RefParameters: []bool{true, false},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "INC REFARG"}, {Source: "INC VALUE"}}},
	}
	program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
	if got := program.operationMutations(program.operations[0]); len(got) != 1 || got[0] != 1 {
		t.Fatalf("REF mutation = %#v", got)
	}
	if got := program.operationMutations(program.operations[1]); len(got) != 0 {
		t.Fatalf("value mutation = %#v", got)
	}
}

func TestCompileSummaryProgramMarksDynamicNamedSettersUnknown(t *testing.T) {
	for _, source := range []string{
		`SETVAR "VALUE", 1`,
		`VARSETEX "VALUES", 1`,
		`RESULT = SETVAR("VALUE", 1)`,
		`RESULT = VARSETEX("VALUES", 1)`,
	} {
		t.Run(source, func(t *testing.T) {
			function := SummaryFunction{
				Name: "SET", Header: "@SET", Profile: value.EngineEmueraEM,
				CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: source}, {Source: "RETURN"}}},
			}
			program := compileSummaryProgram(
				function, map[string]summaryState{"SET": {}}, newSummaryExpressionCache(),
			)
			if program.writes != summaryUnknownMutableWrite {
				t.Fatalf("writes = %#x, want %#x", program.writes, summaryUnknownMutableWrite)
			}
			if !mutation.SameMutationTargets(program.footprint, unknownMutableMutations) {
				t.Fatalf("mutation footprint = %#v", program.footprint)
			}
		})
	}
}

func TestCompileSummaryProgramWidenUnsupportedExecutableCommand(t *testing.T) {
	for _, source := range []string{"CBGREMOVEMAPB", "UNMODELED_COMMAND"} {
		t.Run(source, func(t *testing.T) {
			function := SummaryFunction{
				Name: "DANGER", Header: "@DANGER",
				CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}},
			}
			program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
			op := program.operations[0]
			if !op.unknownCall || op.unknown&summaryUnknownEffects != summaryUnknownEffects ||
				op.writes&summaryUnknownAllWrites != summaryUnknownAllWrites {
				t.Fatalf("unsupported command disposition = %#v", op)
			}
			if calls := program.calls[0]; len(calls) != 0 {
				t.Fatalf("unsupported command invented calls = %#v", calls)
			}
			if !mutation.SameMutationTargets(program.footprint, unknownMutableMutations) {
				t.Fatalf("unsupported command mutations = %#v", program.footprint)
			}
		})
	}
}

func TestCompileSummaryProgramLeavesKnownOperationsUnchanged(t *testing.T) {
	tests := []struct {
		name, source string
		states       map[string]summaryState
	}{
		{"structural", "IF 1", nil},
		{"assignment", "VALUE = 1", nil},
		{"modeled builtin", "PRINT 1", nil},
		{"modeled method", `MAP_CREATE("items")`, nil},
		{"exact user call", "CALL CALLEE", map[string]summaryState{"CALLEE": {}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{Name: "MAIN", Header: "@MAIN", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: test.source}}}}
			program := compileSummaryProgram(function, test.states, newSummaryExpressionCache())
			op := program.operations[0]
			if op.unknownCall || op.unknown&summaryUnknownEffects == summaryUnknownEffects ||
				op.writes&summaryUnknownAllWrites == summaryUnknownAllWrites {
				t.Fatalf("known operation widened: %#v", op)
			}
			if len(program.calls[0]) != 0 && test.name != "exact user call" {
				t.Fatalf("known operation invented calls: %#v", program.calls)
			}
		})
	}
}

func TestCompileSummaryProgramRejectsUnavailableRuntimeCommand(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile value.EngineProfile
	}{{"common", value.EngineCommon}, {"1824", value.EngineEmuera1824}} {
		t.Run(test.name, func(t *testing.T) {
			function := SummaryFunction{
				Name: "F", Profile: test.profile,
				CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "BINPUT 0"}}},
			}
			program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
			if !program.unsupported || program.unknown != summaryUnknownEffects || program.writes != summaryUnknownAllWrites {
				t.Fatalf("unavailable runtime command was modeled: %#v", program)
			}
		})
	}
}

func TestCompileSummaryProgramRejectsUnavailableExpressionMethod(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile value.EngineProfile
		bad     bool
	}{{"common", value.EngineCommon, true}, {"1824", value.EngineEmuera1824, true}, {"em", value.EngineEmueraEM, false}} {
		t.Run(test.name, func(t *testing.T) {
			for _, source := range []string{`VALUE = DT_CLEAR("table")`, `DT_CLEAR("table")`} {
				function := SummaryFunction{
					Name: "F", Header: "@F(ARG)", Profile: test.profile,
					Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"},
					CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: source}}},
				}
				program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
				if test.bad {
					if !program.unsupported || program.unknown != summaryUnknownEffects || program.writes != summaryUnknownAllWrites {
						t.Fatalf("unavailable expression method was modeled: source=%s program=%#v", source, program)
					}
					mutations := program.operationMutations(program.operations[0])
					if len(mutations) != 1 || mutations[0]&1 == 0 {
						t.Fatalf("unsupported call retained REF preservation: source=%s mutations=%v", source, mutations)
					}
					continue
				}
				if program.unsupported || program.unknown != 0 || program.effects&summaryEffectDataTable == 0 {
					t.Fatalf("available expression method was rejected: source=%s program=%#v", source, program)
				}
			}
		})
	}
}

func TestSummaryColonAvailabilityPreservesDeclaredArrayShadow(t *testing.T) {
	for _, shadowed := range []bool{false, true} {
		function := SummaryFunction{
			Name: "F", Header: "@F", Profile: value.EngineEmuera1824,
			CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "VALUE = DT_CLEAR:0"}}},
		}
		if shadowed {
			function.Declarations = []string{"#DIM DT_CLEAR"}
		}
		program := compileSummaryProgram(function, nil, newSummaryExpressionCache())
		if program.unsupported == shadowed {
			t.Fatalf("shadowed=%v: unsupported=%v", shadowed, program.unsupported)
		}
	}
}

func TestUnsupportedExecutableCommandBlocksSummaryPostCapabilities(t *testing.T) {
	function := SummaryFunction{
		Name: "WRITE", Header: "@WRITE",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "VALUE = 1"},
			{Source: "CBGREMOVEMAPB"},
			{Source: "RETURN"},
		}},
		ClaimGlobalValues: map[string]value.Value{"VALUE": Constant(1)},
		GlobalDeclarations: []proofsource.GlobalDeclaration{
			testSummaryDeclaration("global.erh:1", "#DIM VALUE"),
		},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["WRITE"]
	if !verification.CallClaims || verification.Fields&SummaryCallSafetyFields == SummaryCallSafetyFields {
		t.Fatalf("unsupported command certified call safety: %#v", verification)
	}
	if len(verification.PostTokens) != 0 || verification.Preservation != (SummaryPreservationToken{}) {
		t.Fatalf("unsupported command published capabilities: %#v", verification)
	}
}

func TestTryListBlocksSummaryPostCapabilities(t *testing.T) {
	for _, command := range []string{"TRYCALLLIST", "TRYJUMPLIST"} {
		t.Run(command, func(t *testing.T) {
			function := SummaryFunction{
				Name: "MAIN", Header: "@MAIN",
				CFG: graph.CFGCertificate{Nodes: []graph.Node{
					{Source: command},
					{Source: "FUNC TOUCH"},
					{Source: "ENDFUNC"},
					{Source: "RETURN"},
				}},
				ClaimUnknown: summaryUnknownEffects, ClaimWrites: summaryUnknownAllWrites,
				ClaimMayReturn: true,
				ClaimMutations: []mutation.MutationTarget{
					{Kind: mutation.MutationUnknownGlobals}, {Kind: mutation.MutationUnknownRefs}, {Kind: mutation.MutationUnknownElements},
				},
			}
			verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["MAIN"]
			if verification.Fields&SummaryCallSafetyFields == SummaryCallSafetyFields {
				t.Fatalf("TRY-list retained summary safety: %#v", verification)
			}
		})
	}
}

func TestUnsupportedExecutableCommandInvalidatesRefPostState(t *testing.T) {
	function := SummaryFunction{
		Name: "WRITE", Header: "@WRITE(REFARG)", Parameters: []string{"REFARG"}, RefParameters: []bool{true},
		Declarations: []string{"#DIM REF REFARG"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "REFARG = 1"},
			{Source: "CBGREMOVEMAPB"},
			{Source: "RETURN"},
		}},
		ClaimUnknown: summaryUnknownEffects, ClaimWrites: summaryUnknownAllWrites, ClaimMayReturn: true,
		ClaimMutations: []mutation.MutationTarget{
			{Kind: mutation.MutationUnknownGlobals}, {Kind: mutation.MutationUnknownRefs}, {Kind: mutation.MutationUnknownElements},
		},
		ClaimRefValues: map[int]value.Value{0: Constant(1)},
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["WRITE"]
	if !verification.CallClaims {
		t.Fatal("matching conservative call marker was rejected")
	}
	if len(verification.PostTokens) != 0 || verification.Preservation != (SummaryPreservationToken{}) {
		t.Fatalf("unsupported command retained ref post capability: %#v", verification)
	}
}

func TestVerifySummaryClaimsReportsMissingCallClaim(t *testing.T) {
	function := SummaryFunction{
		Name: "VALUE", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}}},
		ClaimEffects: summaryEffectEngine, ClaimMayReturn: true,
	}
	external := map[string]*SummaryCapability{
		"CALLEE": testEffectCapability(t, "CALLEE", "RESULT = 1", summaryEffectEngine),
	}
	verification := VerifySummaryClaims([]SummaryFunction{function}, external)["VALUE"]
	if verification.CallClaims {
		t.Fatal("missing call claim matched source-derived calls")
	}
	if verification.Fields != 0 {
		t.Fatalf("missing call claim certified fields %#x", verification.Fields)
	}
	function.Calls = map[int][]SummaryCall{0: {{Target: "CALLEE"}}}
	verification = VerifySummaryClaims([]SummaryFunction{function}, external)["VALUE"]
	if !verification.CallClaims {
		t.Fatal("matching call claim was rejected")
	}
	if verification.Fields&SummaryControlFields != SummaryControlFields {
		t.Fatalf("matching call claim fields = %#x", verification.Fields)
	}
}

func TestSummaryStaticFormattedAssignment(t *testing.T) {
	for _, tc := range []struct {
		source string
		valid  bool
	}{
		{`FAKE(1) {1}`, true},
		{`ordinary text`, true},
		{`text {1} {2}`, true},
		{`text {1+2} %"hi"%`, true},
		{`text {0 && FAKE(1)}`, false},
		{`text {1,5}`, false},
		{`text {FAKE(1)}`, false},
		{`text {++USER_N}`, false},
		{`text {1/0}`, false},
		{`text \@1?yes#no\@`, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			fn := SummaryFunction{Name: "F", Header: "@F", Profile: value.EngineCommon, Declarations: []string{"#DIMS USER_X"}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "USER_X = " + tc.source}}}}
			program := compileSummaryProgram(fn, nil, newSummaryExpressionCache())
			if got := program.operations[0].assignment.valid; got != tc.valid {
				t.Fatalf("assignment valid = %t, want %t", got, tc.valid)
			}
		})
	}
}

func TestSummaryStaticFormValue(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{` \sA{1+2}%" hi "%\s `, `A3 hi `},
		{`{1}%" x " %{2}`, `1 x 2`},
		{`\{x\} {2}`, `{x} 2`},
	} {
		got, ok := summaryStaticForm(tc.source, newSummaryExpressionCache(), policy.NamePolicy{})
		if !ok || got != tc.want {
			t.Errorf("summaryStaticForm(%q) = %q, %v; want %q", tc.source, got, ok, tc.want)
		}
	}
}

func TestGraphicsCallDiscovery(t *testing.T) {
	for _, test := range []struct {
		expression           string
		discovered, required bool
	}{
		{"GCLEAR(RAND(2), STOP())", true, true},
		{"GCLEAR(RAND(2)-1, STOP())", true, false},
		{"GCLEAR(-1, STOP())", false, false},
		{"GCLEAR(0, 0, 0, 0, 1, STOP())", true, false},
		{"GCLEAR(0, -1, 0, 0, 1, STOP())", false, false},
		{`CBGSETBUTTONSPRITE(RAND(2), "a", "b", STOP(), 0, 1)`, true, true},
		{`CBGSETBUTTONSPRITE(0, "a", "b", 2147483648, STOP(), 1)`, false, false},
	} {
		states := map[string]summaryState{"STOP": {mayReturn: false}}
		f := SummaryFunction{Name: "F", Header: "@F", Profile: value.EngineEmueraEM, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + test.expression}}}}
		program := compileSummaryProgram(f, states, newSummaryExpressionCache())
		stop := make([]bool, 1)
		setSummaryNonReturning(f, program.calls, states, stop, program)
		calls := program.calls[0]
		found := len(calls) == 1 && calls[0].Target == "STOP"
		if found != test.discovered || stop[0] != test.required {
			t.Errorf("%s: calls=%v nonreturning=%v", test.expression, calls, stop[0])
		}
	}
}
