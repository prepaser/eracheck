package graph_test

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"fmt"
	"slices"
	"strings"
	"testing"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

const (
	unreachablePrint      = "PRINTL unreachable"
	nonReturningAfterLine = "PRINTL after"
)

func literalCertificate(value int) expr.ExprCertificate {
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(value)}},
		Root:  1,
	}
}

type cfgFactMap map[string]expr.Fact

func (facts cfgFactMap) Lookup(name string) (expr.Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}

func constFactCertificate(name string, value int) expr.ExprCertificate {
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: name, Value: value2.Constant(value), Auth: "state", Present: true}},
		Root:  1, Facts: cfgFactMap{name: {Value: value2.Constant(value), Auth: "state"}},
	}
}

func TestCFGRejectsBlankSourceMetadata(t *testing.T) {
	node := graph.Node{Source: " \t", Command: "QUIT", Name: "FORGED", Target: "FORGED", Label: true, DynamicTarget: true}
	authenticated := graph.AuthenticateNode(node, policy.DefaultNamePolicy())
	if authenticated.Source != "" || authenticated.Command != "" || authenticated.Name != "" || authenticated.Target != "" || authenticated.Label || authenticated.DynamicTarget {
		t.Fatalf("blank source retained metadata: %#v", authenticated)
	}
	reachable := engine.Reachable(graph.CFGCertificate{Nodes: []graph.Node{node, {Source: "PRINTL reachable"}}})
	if len(reachable) < 2 || !reachable[1] {
		t.Fatalf("blank source retained non-returning command: %v", reachable)
	}
}

func TestCFGRejectsConditionCertificatePolicyMismatch(t *testing.T) {
	exact := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	condition := constFactCertificate("FLAG", 0)
	certificate := graph.CFGCertificate{
		NamePolicy: exact,
		Nodes: []graph.Node{
			{Source: "IF FLAG", Condition: condition},
			{Source: "PRINTL reachable"},
			{Source: "ENDIF"},
		},
	}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 2 || !reachable[1] {
		t.Fatalf("mismatched condition policy removed edge: %v", reachable)
	}
}

func TestCompileOwnedMatchesCopyingCompiler(t *testing.T) {
	nodes := make([]graph.Node, 3, 4)
	nodes[0] = graph.Node{Source: "IF 0", Condition: literalCertificate(0)}
	nodes[1] = graph.Node{Source: unreachablePrint}
	nodes[2] = graph.Node{Source: "ENDIF"}
	copying := engine.Compile(graph.CFGCertificate{Nodes: append([]graph.Node(nil), nodes...)}).Reachable(nil)
	certificate := graph.CFGCertificate{Nodes: nodes}
	owned := engine.CompileOwned(&certificate).Reachable(nil)
	if len(certificate.Nodes) != len(nodes) || len(copying) != len(owned) {
		t.Fatalf("owned compile shape = %d/%d, reachable = %v/%v", len(certificate.Nodes), len(nodes), owned, copying)
	}
	for i := range copying {
		if copying[i] != owned[i] {
			t.Fatalf("owned compile reachable = %v, want %v", owned, copying)
		}
	}
}

func TestCFGRejectsUnauthenticatedStaticTarget(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "GOTO END", Command: "GOTO", Target: "OTHER"},
		{Source: unreachablePrint},
		{Source: "$END", Label: true, Name: "OTHER"},
	}}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 3 || reachable[1] || !reachable[2] {
		t.Fatalf("authenticated target reachability = %v", reachable)
	}
}

func TestCFGAuthenticatesCallTargetBeforeArguments(t *testing.T) {
	certificate := graph.CFGCertificate{
		Nodes: []graph.Node{
			{Source: "TRYCCALL KNOWN(RESULT:0, RESULT:1)"},
			{Source: "CATCH"},
			{Source: "RETURN"},
			{Source: "ENDCATCH"},
		},
		Available: map[string]bool{"KNOWN": true},
	}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 3 || reachable[2] {
		t.Fatalf("known call catch reachability = %v", reachable)
	}
}

func TestCFGAuthenticatesConditionFromSource(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF 0", Condition: literalCertificate(0)},
		{Source: unreachablePrint},
		{Source: "ENDIF"},
	}}
	if reachable := engine.Reachable(certificate); len(reachable) < 2 || reachable[1] {
		t.Fatalf("authenticated condition reachability = %v", reachable)
	}
	certificate.Nodes[0].Source = "IF 1"
	if reachable := engine.Reachable(certificate); len(reachable) < 2 || !reachable[1] {
		t.Fatalf("mismatched condition removed an edge: %v", reachable)
	}
}

func TestCFGSkipsStaticallyEmptyForBody(t *testing.T) {
	for _, test := range []struct {
		header string
		body   bool
	}{
		{header: "FOR I, 1, 1", body: false},
		{header: "FOR I, 0, 3, -1", body: false},
		{header: "FOR I, 3, 0, -1", body: true},
		{header: "FOR I, 0, 3, 0", body: false},
		{header: "FOR I, 1 + 1, 1", body: false},
		{header: "FOR A:0, 1, 1", body: false},
		{header: "FOR I, 10, I + 2", body: true},
		{header: "FOR I, 10, I - 2", body: false},
		{header: "FOR I, 10, 12, I - 9", body: true},
	} {
		t.Run(test.header, func(t *testing.T) {
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: []graph.Node{
				{Source: test.header},
				{Source: unreachablePrint},
				{Source: "NEXT"},
				{Source: "RETURN"},
			}})
			if len(reachable) < 4 || !reachable[0] || reachable[1] != test.body || !reachable[3] {
				t.Fatalf("FOR reachability = %v", reachable)
			}
		})
	}
}

func TestCFGKeepsExplicitGotoIntoEmptyForBody(t *testing.T) {
	for _, command := range []string{"GOTO BODY", "TRYGOTO BODY"} {
		t.Run(command, func(t *testing.T) {
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: []graph.Node{
				{Source: command},
				{Source: "FOR I, 1, 1"},
				{Source: "$BODY"},
				{Source: "PRINTL reachable"},
				{Source: "NEXT"},
				{Source: "RETURN"},
			}})
			if len(reachable) < 6 || !reachable[0] || !reachable[1] || !reachable[2] || !reachable[3] || !reachable[4] || !reachable[5] {
				t.Fatalf("empty FOR explicit jump reachability = %v", reachable)
			}
		})
	}
}

func TestLiteralDisabledRegionRequiresSourceLiteralAndWholeRegion(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "IF 0 == 1", Condition: expr.ExprCertificate{
			Nodes: []expr.ExprNode{
				{},
				{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(0)},
				{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(1)},
				{Kind: expr.ExprBinary, Symbol: "==", Left: 1, Right: 2},
			},
			Root: 3,
		}},
		{Source: "PRINTL first"},
		{Source: "PRINTL second"},
		{Source: "ENDIF"},
	}}
	witness := graph.LiteralDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2}}
	if !engine.CertifiesLiteralDisabledRegion(certificate, witness) {
		t.Fatal("literal-disabled region was not certified")
	}
	witness.Nodes = []int{1}
	if engine.CertifiesLiteralDisabledRegion(certificate, witness) {
		t.Fatal("partial region was certified")
	}
	certificate.Nodes[0].Condition.Nodes[1] = expr.ExprNode{
		Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "FLAG", Value: value2.Constant(0), Present: true,
	}
	certificate.Nodes[0].Source = "IF FLAG == 1"
	if engine.CertifiesLiteralDisabledRegion(certificate, graph.LiteralDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 2}}) {
		t.Fatal("fact-backed condition was certified as literal")
	}
}

func TestLiteralDisabledRegionRejectsDeadShortCircuitOperand(t *testing.T) {
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{
			{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(0)},
			{Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "FLAG", Value: value2.Constant(1), Present: true},
			{Kind: expr.ExprBinary, Symbol: "&&", Left: 1, Right: 2},
		},
		Root: 3,
	}
	if _, ok := expr.VerifyLiteralCondition("0 && FLAG", certificate); ok {
		t.Fatal("short-circuited fact was accepted as literal syntax")
	}
}

func TestCFGAuthenticatesCasesFromSource(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "SELECTCASE 2", Condition: literalCertificate(2)},
		{Source: "CASE 1"},
		{Source: "PRINTL wrong"},
		{Source: "CASE 2"},
		{Source: "PRINTL selected"},
		{Source: "ENDSELECT"},
	}}
	reachable := engine.Reachable(certificate)
	if len(reachable) < 5 || reachable[2] || !reachable[4] {
		t.Fatalf("authenticated CASE reachability = %v", reachable)
	}
}

func TestCFGAuthenticatesCaseRangesAndComparisons(t *testing.T) {
	tests := []struct {
		selector int
		clause   string
		matched  bool
	}{
		{2, "CASE 1 TO 3", true},
		{4, "CASE 1 TO 3", false},
		{2, "CASE IS >= 2", true},
		{1, "CASE IS > 2", false},
		{2, "CASE 1,2,3", true},
		{2, "CASE", true},
	}
	for _, test := range tests {
		certificate := graph.CFGCertificate{Nodes: []graph.Node{
			{Source: fmt.Sprintf("SELECTCASE %d", test.selector), Condition: literalCertificate(test.selector)},
			{Source: test.clause},
			{Source: "RETURN"},
			{Source: "CASEELSE"},
			{Source: "RETURN"},
			{Source: "ENDSELECT"},
		}}
		reachable := engine.Reachable(certificate)
		if got := reachable[2]; got != test.matched {
			t.Errorf("selector %d, %q matched = %v", test.selector, test.clause, got)
		}
	}
}

func TestCFGAuthenticatesLiteralFormTargetFromSource(t *testing.T) {
	node := graph.AuthenticateNode(graph.Node{Source: "CALLFORM set,\"%{}\"", Target: "OTHER", DynamicTarget: true}, policy.DefaultNamePolicy())
	if node.Target != "SET" || node.DynamicTarget || node.FormTarget != nil {
		t.Fatalf("literal FORM target = %#v", node)
	}
	if node := graph.AuthenticateNode(graph.Node{Source: "CALLFORM %SET%,VALUE"}, policy.DefaultNamePolicy()); node.Target != "" {
		t.Fatalf("unresolved FORM target = %#v", node)
	}
}

func TestCFGNonReturningCallsRequireEagerSourceEvaluation(t *testing.T) {
	targets := map[string]bool{"STOP": true}
	control := func(source string) []graph.Node {
		return []graph.Node{{Source: source}, {Source: "PRINTL branch"}, {Source: "ENDIF"}, {Source: "PRINTL after"}}
	}
	for _, test := range []struct {
		name  string
		nodes []graph.Node
		line  int
		want  bool
	}{
		{"direct call", []graph.Node{{Source: "CALL STOP"}, {Source: nonReturningAfterLine}}, 1, false},
		{"static form call", []graph.Node{{Source: "CALLFORM STOP"}, {Source: nonReturningAfterLine}}, 1, false},
		{"returning call argument", []graph.Node{{Source: "CALL OTHER(STOP())"}, {Source: nonReturningAfterLine}}, 1, false},
		{"eager logical left", control("IF STOP() && FLAG"), 3, false},
		{"eager logical right", control("IF 1 && STOP()"), 3, false},
		{"selected ternary arm", control("IF 0 ? 1 # STOP()"), 3, false},
		{"dead and right", control("IF 0 && STOP()"), 3, true},
		{"dead or right", control("IF 1 || STOP()"), 3, true},
		{"unknown and right", control("IF FLAG && STOP()"), 3, true},
		{"unknown ternary arm", control("IF FLAG ? STOP() # 0"), 3, true},
		{"malformed expression", control("IF STOP("), 3, true},
		{"optional call", []graph.Node{{Source: "TRYCALL STOP"}, {Source: nonReturningAfterLine}}, 1, true},
		{"malformed direct call", []graph.Node{{Source: "CALL STOP("}, {Source: nonReturningAfterLine}}, 1, true},
		{"malformed static form", []graph.Node{{Source: "CALLFORM STOP("}, {Source: nonReturningAfterLine}}, 1, true},
		{"unverified dynamic form", []graph.Node{{Source: "CALLFORM %TARGET%"}, {Source: nonReturningAfterLine}}, 1, true},
		{"unknown assignment short circuit", []graph.Node{{Source: "VALUE = FLAG && STOP()"}, {Source: nonReturningAfterLine}}, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: test.nodes, NonReturningTargets: targets})
			if len(reachable) <= test.line || reachable[test.line] != test.want {
				t.Fatalf("Reachable() = %v, want line %d = %v", reachable, test.line, test.want)
			}
		})
	}
}

func TestCFGOptionalNonReturningCallAvailability(t *testing.T) {
	for _, present := range []bool{false, true} {
		certificate := graph.CFGCertificate{
			Nodes:     []graph.Node{{Source: "TRYCALL STOP"}, {Source: nonReturningAfterLine}},
			Available: map[string]bool{"STOP": present}, NonReturningTargets: map[string]bool{"STOP": true},
		}
		if reachable := engine.Reachable(certificate); reachable[1] == present {
			t.Fatalf("present = %v: reachable = %v", present, reachable)
		}
	}
}

func TestCFGLoopAndTryListRecovery(t *testing.T) {
	tests := []struct {
		name  string
		nodes []graph.Node
		want  []bool
	}{
		{"while-break", []graph.Node{{Source: "WHILE 1"}, {Source: "BREAK"}, {Source: "WEND"}, {Source: "RETURN"}}, []bool{true, true, false, true}},
		{"do-continue", []graph.Node{{Source: "DO"}, {Source: "CONTINUE"}, {Source: "PRINTL skipped"}, {Source: "LOOP 0"}, {Source: "RETURN"}}, []bool{true, true, false, true, true}},
		{"for-next", []graph.Node{{Source: "FOR I,0,1"}, {Source: "CONTINUE"}, {Source: "PRINTL skipped"}, {Source: "NEXT"}, {Source: "RETURN"}}, []bool{true, true, false, true, true}},
		{"try-list", []graph.Node{{Source: "TRYCALLLIST"}, {Source: "FUNC F"}, {Source: "ENDFUNC"}, {Source: "RETURN"}}, []bool{true, false, false, true}},
		{"malformed-loop", []graph.Node{{Source: "WEND"}, {Source: "PRINTL reachable"}}, []bool{true, true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: test.nodes})
			if len(reachable) < len(test.nodes) || !slices.Equal(reachable[:len(test.nodes)], test.want) {
				t.Fatalf("Reachable() = %v, want %v", reachable, test.want)
			}
		})
	}
}

func TestCFGOptionalTransfersUseExactTargets(t *testing.T) {
	tests := []struct {
		name      string
		source    string
		available map[string]bool
		wantAfter bool
	}{
		{"tail jump present", "TRYJUMP STOP", map[string]bool{"STOP": true}, false},
		{"tail jump missing", "TRYJUMP MISSING", map[string]bool{}, true},
		{"goto present", "TRYGOTO DEST", map[string]bool{}, false},
		{"goto missing", "TRYGOTO MISSING", map[string]bool{}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source := []graph.Node{{Source: test.source}, {Source: "PRINTL after"}}
			if strings.HasPrefix(test.source, "TRYGOTO DEST") {
				source = append(source, graph.Node{Source: "$DEST", Label: true, Name: "DEST"})
			}
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: source, Available: test.available})
			if reachable[1] != test.wantAfter {
				t.Fatalf("reachable = %v, want after=%v", reachable, test.wantAfter)
			}
		})
	}
}

func TestCFGUnavailableTerminalKeepsFallthrough(t *testing.T) {
	nodes := []graph.Node{{Source: "FORCE_QUIT"}, {Source: "PRINTL after"}}
	for _, test := range []struct {
		name      string
		profile   value2.EngineProfile
		wantAfter bool
	}{
		{"emuera-em", value2.EngineEmueraEM, false},
		{"emuera-1824", value2.EngineEmuera1824, true},
		{"common", value2.EngineCommon, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: nodes, Profile: test.profile})
			if reachable[1] != test.wantAfter {
				t.Fatalf("reachable = %v, want after=%v", reachable, test.wantAfter)
			}
		})
	}
}

func TestCFGTryListsSelectFirstKnownTarget(t *testing.T) {
	gotolist := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "TRYGOTOLIST"}, {Source: "FUNC DEST"}, {Source: "ENDFUNC"},
		{Source: "PRINTL after"}, {Source: "$DEST", Label: true, Name: "DEST"},
	}, Available: map[string]bool{}}
	reachable := engine.Reachable(gotolist)
	if reachable[3] || !reachable[4] {
		t.Fatalf("TRYGOTOLIST reachable = %v", reachable)
	}
	backward := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "GOTO RUN"}, {Source: "$BEFORE"}, {Source: "RETURN"}, {Source: "$RUN"},
		{Source: "TRYGOTOLIST"}, {Source: "FUNC BEFORE"}, {Source: "FUNC AFTER"}, {Source: "ENDFUNC"},
		{Source: "$AFTER"}, {Source: "RETURN"},
	}, Available: map[string]bool{}}
	if reachable := engine.Reachable(backward); !reachable[1] || reachable[8] {
		t.Fatalf("backward TRYGOTOLIST reachable = %v", reachable)
	}

	jump := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "TRYJUMPLIST"}, {Source: "FUNC STOP"}, {Source: "ENDFUNC"},
		{Source: "PRINTL after"},
	}, Available: map[string]bool{"STOP": true}}
	if reachable := engine.Reachable(jump); reachable[3] {
		t.Fatalf("TRYJUMPLIST reachable = %v", reachable)
	}

	call := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "TRYCALLLIST"}, {Source: "FUNC STOP"}, {Source: "ENDFUNC"},
		{Source: "PRINTL after"},
	}, Available: map[string]bool{"STOP": true}, NonReturningTargets: map[string]bool{"STOP": true}}
	if reachable := engine.Reachable(call); reachable[3] {
		t.Fatalf("non-returning TRYCALLLIST reachable = %v", reachable)
	}
}

func TestCFGDynamicLocalJumpPreservesEveryLabel(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "GOTOFORM %TARGET%", Command: "GOTOFORM"},
		{Source: "$ONE", Label: true, Name: "ONE"},
		{Source: "RETURN"},
		{Source: "$TWO", Label: true, Name: "TWO"},
		{Source: "RETURN"},
	}}
	reachable := engine.Reachable(certificate)
	if !reachable[1] || !reachable[3] {
		t.Fatalf("dynamic jump reachability = %v", reachable)
	}
}

func TestCFGCatchOutcomeMatrix(t *testing.T) {
	tests := []struct {
		name      string
		command   string
		target    string
		available map[string]bool
		closed    bool
		want      []bool
	}{
		{"known-call", "TRYCCALL", "KNOWN", map[string]bool{"KNOWN": true}, true, []bool{true, true, false, false, false, true, true}},
		{"missing-call", "TRYCCALL", "MISSING", map[string]bool{}, true, []bool{true, false, false, true, true, true, true}},
		{"unknown-call", "TRYCCALL", "UNKNOWN", nil, false, []bool{true, true, false, true, true, true, true}},
		{"jump", "TRYCJUMP", "KNOWN", map[string]bool{"KNOWN": true}, true, []bool{true, false, false, false, false, false, false}},
		{"goto", "TRYCGOTO", "LABEL", nil, true, []bool{true, false, false, false, false, true, true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			nodes := []graph.Node{
				{Source: test.command + " " + test.target, Command: test.command, Target: test.target},
				{Source: "PRINTL success"},
				{Source: "CATCH"},
				{Source: "PRINTL failure"},
				{Source: "ENDCATCH"},
				{Source: "$LABEL", Label: true, Name: "LABEL"},
				{Source: "RETURN"},
			}
			reachable := engine.Reachable(graph.CFGCertificate{Nodes: nodes, Available: test.available, ClosedProfile: test.closed})
			if len(reachable) < len(nodes) || !slices.Equal(reachable[:len(nodes)], test.want) {
				t.Fatalf("Reachable() = %v, want %v", reachable, test.want)
			}
		})
	}
}

func TestCFGSourceCommandHonorsSyntaxPolicy(t *testing.T) {
	nodes := []graph.Node{{Source: "GOTO　DONE"}, {Source: "PRINTL dead"}, {Source: "$DONE"}, {Source: "RETURN"}}
	if reachable := engine.Reachable(graph.CFGCertificate{Nodes: nodes, SyntaxPolicy: policy.SyntaxPolicy{Configured: true}}); !reachable[1] {
		t.Fatal("full-width separator was accepted while disabled")
	}
	if reachable := engine.Reachable(graph.CFGCertificate{Nodes: nodes, SyntaxPolicy: policy.SyntaxPolicy{AllowFullWidthSpace: true, Configured: true}}); reachable[1] {
		t.Fatal("full-width separator was not accepted while enabled")
	}
	caseSensitive := policy.SyntaxPolicy{CommandCaseSensitive: true, Configured: true}
	strictNodes := []graph.Node{{Source: "goto DONE"}, {Source: "PRINTL dead"}, {Source: "$DONE"}, {Source: "RETURN"}}
	if reachable := engine.Reachable(graph.CFGCertificate{Nodes: strictNodes, SyntaxPolicy: caseSensitive}); !reachable[1] {
		t.Fatal("lowercase command was accepted in command-sensitive mode")
	}
}

func TestCFGNativePreprocessorKeywordsRemainExact(t *testing.T) {
	for _, test := range []struct {
		source, command string
	}{
		{"[IF_DEBUG]", "PPIF"},
		{"[ENDIF]", "PPENDIF"},
		{"[if_debug]", ""},
		{"[endif]", ""},
	} {
		node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: test.source}, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
		if node.Command != test.command {
			t.Errorf("%q command = %q, want %q", test.source, node.Command, test.command)
		}
	}
}

func TestCFGSourceCommandDoesNotTrimNonRuntimeWhitespace(t *testing.T) {
	node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: "\u00a0IF 1"}, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
	if node.Command == "IF" {
		t.Fatal("non-runtime leading whitespace was accepted")
	}
}

func TestCFGNonemptyForExitsThroughNext(t *testing.T) {
	compiled := engine.Compile(graph.CFGCertificate{Nodes: []graph.Node{
		{Source: "FOR I, 10, I + 2"},
		{Source: "PRINTL body"},
		{Source: "NEXT"},
		{Source: "RETURN"},
	}})
	if compiled == nil {
		t.Fatal("FOR CFG was rejected")
	}
	head := compiled.Successors(0)
	next := compiled.Successors(2)
	if len(head) != 1 || head[0] != 1 || len(next) != 2 || !slices.Contains(next, uint32(3)) {
		t.Fatalf("FOR successors = %v; NEXT successors = %v", head, next)
	}
}
