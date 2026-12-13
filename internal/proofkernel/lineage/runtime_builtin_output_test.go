package lineage

import (
	"sync"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestAuthenticatedBuiltinOutput(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lines     []string
		statement string
		method    string
		want      BuiltinOutputEffect
	}{
		{"released table", []string{"@MAIN", "#DIMS USER_S,2", `DT_RELEASE "T"`, `DT_TOXML "T",USER_S:1`, "RETURN"}, `DT_TOXML "T",USER_S:1`, "DT_TOXML", BuiltinOutputNoWrite},
		{"released table formatted", []string{"@MAIN", "#DIMS USER_S,2", `DT_RELEASE "T"`, `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "RETURN"}, `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "DT_TOXML", BuiltinOutputNoWrite},
		{"released table formatted aligned", []string{"@MAIN", "#DIMS USER_S,2", `DT_RELEASE "T"`, `PRINTFORM %DT_TOXML("T",USER_S:1),6,RIGHT%`, "RETURN"}, `PRINTFORM %DT_TOXML("T",USER_S:1),6,RIGHT%`, "DT_TOXML", BuiltinOutputNoWrite},
		{"conditional release formatted", []string{"@MAIN", "#DIMS USER_S,2", "IF USER_N", `DT_RELEASE "T"`, "ENDIF", `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "RETURN"}, `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "DT_TOXML", BuiltinOutputUnknown},
		{"other key formatted", []string{"@MAIN", "#DIMS USER_S,2", `DT_RELEASE "OTHER"`, `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "RETURN"}, `PRINTFORM %DT_TOXML("T",USER_S:1)%`, "DT_TOXML", BuiltinOutputUnknown},
		{"released table expression", []string{"@MAIN", "#DIMS USER_S,2", "#DIMS USER_R", `DT_RELEASE "T"`, `USER_R '= DT_TOXML("T",USER_S:1)`, "RETURN"}, `USER_R '= DT_TOXML("T",USER_S:1)`, "DT_TOXML", BuiltinOutputNoWrite},
		{"released document expression", []string{"@MAIN", "#DIMS USER_S,2", `XML_RELEASE "T"`, `USER_N=XML_GET_BYNAME("T","/root",USER_S:1,4)`, "RETURN"}, `USER_N=XML_GET_BYNAME("T","/root",USER_S:1,4)`, "XML_GET_BYNAME", BuiltinOutputNoWrite},
		{"released document", []string{"@MAIN", "#DIMS USER_S,2", `XML_RELEASE "T"`, `XML_GET_BYNAME "T","/root",USER_S:1,4`, "RETURN"}, `XML_GET_BYNAME "T","/root",USER_S:1,4`, "XML_GET_BYNAME", BuiltinOutputNoWrite},
		{"release bypass", []string{"@MAIN", "#DIMS USER_S,2", "IF USER_R", "GOTO SKIP", "ENDIF", `DT_RELEASE "T"`, "$SKIP", `DT_TOXML "T",USER_S:1`, "RETURN"}, `DT_TOXML "T",USER_S:1`, "DT_TOXML", BuiltinOutputUnknown},
		{"missing name", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "RETURN", "@OTHER", "RETURN"}, `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "ENUMFUNCBEGINSWITH", BuiltinOutputNoWrite},
		{"regex two args", []string{"@MAIN", `USER_R=REGEXPMATCH("x","x")`, "RETURN"}, `USER_R=REGEXPMATCH("x","x")`, "REGEXPMATCH", BuiltinOutputNoWrite},
		{"regex disabled flag", []string{"@MAIN", `USER_R=REGEXPMATCH("x","x",0)`, "RETURN"}, `USER_R=REGEXPMATCH("x","x",0)`, "REGEXPMATCH", BuiltinOutputNoWrite},
		{"regex enabled flag", []string{"@MAIN", `USER_R=REGEXPMATCH("x","x",1)`, "RETURN"}, `USER_R=REGEXPMATCH("x","x",1)`, "REGEXPMATCH", BuiltinOutputUnknown},
		{"matching name", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("OTHER")`, "RETURN", "@OTHER", "RETURN"}, `USER_R=ENUMFUNCBEGINSWITH("OTHER")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
		{"matching case folded prefix", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("oth")`, "RETURN", "@OTHER", "RETURN"}, `USER_R=ENUMFUNCBEGINSWITH("oth")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
		{"duplicate function", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "RETURN", "@OTHER", "RETURN", "@OTHER", "RETURN"}, `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
		{"nonascii function", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "RETURN", "@\u00c9XAMPLE", "RETURN"}, `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
		{"fresh table", []string{"@MAIN", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, "RESULT=0", `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputResultZero},
		{"raw string release", []string{"@MAIN", "#DIMS USER_TEXT", `USER_TEXT=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"raw string create", []string{"@MAIN", "#DIMS USER_TEXT", `USER_N=DT_RELEASE("T")`, `USER_TEXT=DT_CREATE("T")`, `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"raw string select", []string{"@MAIN", "#DIMS USER_TEXT", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, `USER_TEXT=DT_SELECT("T")`, "RETURN"}, `USER_TEXT=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"raw string regex", []string{"@MAIN", "#DIMS USER_TEXT", `USER_TEXT=REGEXPMATCH("x","x")`, "RETURN"}, `USER_TEXT=REGEXPMATCH("x","x")`, "REGEXPMATCH", BuiltinOutputUnknown},
		{"raw string enum", []string{"@MAIN", "#DIMS USER_TEXT", `USER_TEXT=ENUMFUNCBEGINSWITH("NO_SUCH")`, "RETURN"}, `USER_TEXT=ENUMFUNCBEGINSWITH("NO_SUCH")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
		{"direct table commands", []string{"@MAIN", `DT_RELEASE "T"`, `DT_CREATE "T"`, `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputResultZero},
		{"empty explicit output", []string{"@MAIN", "#DIM USER_A,2", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, "USER_A:0=1", `USER_N=DT_SELECT("T",,,USER_A)`, "RETURN"}, `USER_N=DT_SELECT("T",,,USER_A)`, "DT_SELECT", BuiltinOutputNoWrite},
		{"explicit nonempty table", []string{"@MAIN", "#DIM USER_A,2", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, `USER_N=DT_ROW_ADD("T")`, `USER_N=DT_SELECT("T",,,USER_A)`, "RETURN"}, `USER_N=DT_SELECT("T",,,USER_A)`, "DT_SELECT", BuiltinOutputUnknown},
		{"row added", []string{"@MAIN", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, `USER_N=DT_ROW_ADD("T")`, `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"unknown initial table", []string{"@MAIN", `USER_N=DT_CREATE("T")`, `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"conditional create", []string{"@MAIN", `USER_N=DT_RELEASE("T")`, "IF USER_X", `USER_N=DT_CREATE("T")`, "ENDIF", `USER_N=DT_SELECT("T")`, "RETURN"}, `USER_N=DT_SELECT("T")`, "DT_SELECT", BuiltinOutputUnknown},
		{"shadowed method", []string{"@MAIN", `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "RETURN", "@ENUMFUNCBEGINSWITH(ARG)", "#FUNCTION", "RETURNF 1"}, `USER_R=ENUMFUNCBEGINSWITH("NO_SUCH")`, "ENUMFUNCBEGINSWITH", BuiltinOutputUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.lines = append([]string{tc.lines[0], "#DIM USER_N", "#DIM USER_R"}, tc.lines[1:]...)
			lines := make([]source.Line, len(tc.lines))
			var statement uint64
			for i, text := range tc.lines {
				lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
				if text == tc.statement {
					statement = uint64(i + 1)
				}
			}
			catalog := source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}})
			ctx := graph.NewContext(catalog)
			defer ctx.Release()
			authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
			got := AuthenticatedBuiltinOutput(authority, "MAIN", statement, tc.statement, tc.method)
			if got != tc.want {
				t.Fatalf("effect = %v, want %v", got, tc.want)
			}
			if AuthenticatedBuiltinOutput(authority, "MAIN", statement, tc.statement+" "+"GOTO X", tc.method) != BuiltinOutputUnknown {
				t.Fatal("accepted changed source")
			}
		})
	}
}

func TestAuthenticatedBuiltinOutputNodeRejectsForgery(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_N", `USER_N=DT_RELEASE("T")`, `USER_N=DT_CREATE("T")`, "RESULT=0", `USER_N=DT_SELECT("T")`, "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}))
	defer ctx.Release()
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing source function")
	}
	function.CFG.Nodes = append([]Node(nil), function.CFG.Nodes[1:]...)
	function.CFG.Nodes = append(function.CFG.Nodes, Node{})
	at := 3
	if got := AuthenticatedBuiltinOutputNode(function.CFG, "MAIN", at, "DT_SELECT"); got != BuiltinOutputResultZero {
		t.Fatalf("effect = %v", got)
	}
	for _, mutate := range []func(*CFGCertificate){
		func(c *CFGCertificate) { c.Nodes[1].Source = `USER_N=DT_ROW_ADD("T")` },
		func(c *CFGCertificate) { c.FunctionIdentity = "forged" },
		func(c *CFGCertificate) { c.Profile = EngineCommon },
	} {
		changed := function.CFG
		changed.Nodes = append([]Node(nil), changed.Nodes...)
		mutate(&changed)
		if AuthenticatedBuiltinOutputNode(changed, "MAIN", at, "DT_SELECT") != BuiltinOutputUnknown {
			t.Fatal("accepted forged graph or context")
		}
	}
	ctx.Release()
	if AuthenticatedBuiltinOutputNode(function.CFG, "MAIN", at, "DT_SELECT") != BuiltinOutputUnknown {
		t.Fatal("accepted released source authority")
	}
}

func TestBuiltinOutputCacheSourceLifecycle(t *testing.T) {
	lines := []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_R", Active: true}, {ID: 3, Line: 3, EndLine: 3, Text: `USER_R=ENUMFUNCBEGINSWITH("MISSING")`, Active: true}, {ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true}}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	statement := lines[2].Text
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, statement, "ENUMFUNCBEGINSWITH"); got != BuiltinOutputNoWrite {
		t.Fatalf("initial effect = %v", got)
	}
	first, ok := builtinOutputFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing cached source")
	}
	second, ok := builtinOutputFunction(authority, "MAIN")
	if !ok || first != second {
		t.Fatal("source snapshot was not reused")
	}
	lines = append(lines, source.Line{ID: 5, Line: 5, EndLine: 5, Text: "@MISSING_NAME", Active: true}, source.Line{ID: 6, Line: 6, EndLine: 6, Text: "RETURN", Active: true})
	reader.files[0] = lines
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, statement, "ENUMFUNCBEGINSWITH"); got != BuiltinOutputNoWrite {
		t.Fatalf("private snapshot changed: %v", got)
	}
	changed := graph.NewContext(source.CompileDeclarationSnapshot(reader))
	changedAuthority := engine.NewCFGAuthority(changed, nil, EngineEmueraEM)
	if got := AuthenticatedBuiltinOutput(changedAuthority, "MAIN", 3, statement, "ENUMFUNCBEGINSWITH"); got != BuiltinOutputUnknown {
		t.Fatalf("changed catalog reused stale effect: %v", got)
	}
	changed.Release()
	if got := AuthenticatedBuiltinOutput(engine.NewCFGAuthority(ctx, nil, EngineCommon), "MAIN", 3, statement, "ENUMFUNCBEGINSWITH"); got != BuiltinOutputUnknown {
		t.Fatalf("incompatible profile = %v", got)
	}
	ctx.Release()
	if _, ok := ctx.LoadPrivateCache(builtinOutputCacheKey); ok {
		t.Fatal("released context retained cache")
	}
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, statement, "ENUMFUNCBEGINSWITH"); got != BuiltinOutputUnknown {
		t.Fatalf("released authority = %v", got)
	}
}

func TestBuiltinOutputCacheConcurrentRelease(t *testing.T) {
	lines := []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_R", Active: true}, {ID: 3, Line: 3, EndLine: 3, Text: `USER_R=REGEXPMATCH("x","x")`, Active: true}, {ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true}}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}))
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, lines[2].Text, "REGEXPMATCH")
				if got != BuiltinOutputUnknown && got != BuiltinOutputNoWrite {
					t.Errorf("unexpected effect %v", got)
				}
			}
		})
	}
	ctx.Release()
	wg.Wait()
}

func TestBuiltinOutputDoesNotCacheLiveReader(t *testing.T) {
	lines := []source.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_R", Active: true}, {ID: 3, Line: 3, EndLine: 3, Text: `USER_R=REGEXPMATCH("x","x")`, Active: true}, {ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true}}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}
	ctx := graph.NewContext(source.CompileDeclarations(reader))
	defer ctx.Release()
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, lines[2].Text, "REGEXPMATCH"); got != BuiltinOutputUnknown {
		t.Fatalf("live reader effect = %v", got)
	}
	if _, ok := ctx.LoadPrivateCache(builtinOutputCacheKey); ok {
		t.Fatal("cached a live reader")
	}
	lines[2].Text = `USER_R=REGEXPMATCH("x","x",1)`
	if got := AuthenticatedBuiltinOutput(authority, "MAIN", 3, lines[2].Text, "REGEXPMATCH"); got != BuiltinOutputUnknown {
		t.Fatalf("mutated reader effect = %v", got)
	}
}

func TestTablePrefixTracksReleaseAndCreateByPosition(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_R", `USER_R=DT_CREATE("OTHER")`, `USER_R=DT_RELEASE("T")`, `USER_R=DT_CREATE("T")`, "USER_R=0", `USER_R=DT_RELEASE("T")`, `USER_R=DT_CREATE("T")`, `USER_R=DT_RELEASE("OTHER")`, `USER_R=DT_CREATE("OTHER")`, "IF USER_R", "ENDIF", "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}))
	defer ctx.Release()
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("source function unavailable")
	}
	index := newTablePrefixIndex(function)
	position := func(text string, occurrence int) int {
		for i, node := range function.CFG.Nodes {
			if node.Source == text {
				if occurrence == 0 {
					return i
				}
				occurrence--
			}
		}
		t.Fatalf("missing source %q", text)
		return -1
	}
	firstCreate := position(`USER_R=DT_CREATE("T")`, 0)
	secondRelease := position(`USER_R=DT_RELEASE("T")`, 1)
	secondCreate := position(`USER_R=DT_CREATE("T")`, 1)
	otherCreate := position(`USER_R=DT_CREATE("OTHER")`, 1)
	block := position("IF USER_R", 0)
	for _, test := range []struct {
		at   int
		key  string
		want bool
	}{
		{secondCreate + 1, "T", true},
		{firstCreate, "T", false},
		{firstCreate + 1, "T", true},
		{secondRelease + 1, "T", false},
		{otherCreate + 1, "OTHER", false},
		{block + 1, "T", false},
		{block, "T", true},
	} {
		if got := index.fresh(test.at, test.key); got != test.want {
			t.Errorf("at=%d key=%s: fresh=%v, want %v", test.at, test.key, got, test.want)
		}
	}
}

func TestRepeatResetSourceViewRejectsChangedGraphAndRelease(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_N", "REPEAT 1", "REND", "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	ctx := graph.NewContext(source.CompileDeclarationSnapshot(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}))
	authority := engine.NewCFGAuthority(ctx, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("source function unavailable")
	}
	cfg := function.CFG
	cfg.Nodes = []Node{{Source: "REPEAT 1"}, {Source: "REND"}, {Source: "RETURN"}}
	if !CertifiesRepeatCounterReset(cfg, "MAIN", 0) {
		t.Fatal("source-bound REPEAT reset rejected")
	}
	changed := cfg
	changed.Nodes = append([]Node(nil), cfg.Nodes...)
	changed.Nodes[1].Source = "RETURN"
	if CertifiesRepeatCounterReset(changed, "MAIN", 0) {
		t.Fatal("accepted a changed CFG")
	}
	ctx.Release()
	if CertifiesRepeatCounterReset(cfg, "MAIN", 0) {
		t.Fatal("accepted a released source authority")
	}
}
