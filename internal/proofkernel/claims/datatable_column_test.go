package claims

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestDataTableColumnTypeValidationRequiresFreshTable(t *testing.T) {
	const release = `RESULT = DT_RELEASE("db")`
	const create = `RESULT = DT_CREATE("db")`
	const invalid = `RESULT = DT_COLUMN_ADD("db", "label", 0)`
	for _, test := range []struct {
		name   string
		body   []string
		at     int
		shadow bool
		want   bool
	}{
		{name: "missing table", body: []string{release, invalid}, at: 1},
		{name: "fresh table", body: []string{release, create, invalid}, at: 2, want: true},
		{name: "fresh table repeated create", body: []string{release, create, create, invalid}, at: 3, want: true},
		{name: "possibly reused table", body: []string{create, invalid}, at: 1},
		{name: "existing column", body: []string{release, create, `RESULT = DT_COLUMN_ADD("db", "label", 1)`, invalid}, at: 3},
		{name: "default id column", body: []string{release, create, `RESULT = DT_COLUMN_ADD("db", "ID", 0)`}, at: 2},
		{name: "unmodeled column collation", body: []string{release, create, `RESULT = DT_COLUMN_ADD("db", "i d", 0)`}, at: 2},
		{name: "unknown call", body: []string{release, create, "CALL UNKNOWN", invalid}, at: 3},
		{name: "form call", body: []string{release, create, "CALLFORM UNKNOWN", invalid}, at: 3},
		{name: "evaluated source", body: []string{release, create, "PRINTFORMS ARGS", invalid}, at: 3},
		{name: "engine reset", body: []string{release, create, "RESETDATA", invalid}, at: 3},
		{name: "dynamic method", body: []string{release, create, `RESULT = GETMETH("CHANGE", 0)`, invalid}, at: 3},
		{name: "read only call", body: []string{release, create, "RESULT = ABS(1)", invalid}, at: 3, want: true},
		{name: "other table", body: []string{release, create, `RESULT = DT_CREATE("other")`, invalid}, at: 3, want: true},
		{name: "dynamic release", body: []string{release, create, "RESULT = DT_RELEASE(ARGS)", invalid}, at: 3},
		{name: "both branches create", body: []string{release, "IF FLAG:0", create, "ELSE", create, "ENDIF", invalid}, at: 6, want: true},
		{name: "one branch creates", body: []string{release, "IF FLAG:0", create, "ENDIF", invalid}, at: 4},
		{name: "loop has unknown initial table", body: []string{"$TOP", invalid, release, create, "GOTO TOP"}, at: 1},
		{name: "shadowed create", body: []string{release, create, invalid}, at: 2, shadow: true},
		{name: "nested call is not root validation", body: []string{release, create, `RESULT = DT_COLUMN_ADD("db", "label", 1, DT_COLUMN_ADD("missing", "label", 0))`}, at: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := append([]string{"@MAIN"}, test.body...)
			texts = append(texts, "RETURN")
			if test.shadow {
				texts = append(texts, "@DT_CREATE(ARG)", "#FUNCTION", "RETURNF 1")
			}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
			certificate := CFGCertificate{Profile: EngineEmueraEM, Authority: engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)}
			for _, source := range test.body {
				certificate.Nodes = append(certificate.Nodes, Node{Source: source})
			}
			if got := DataTableColumnTypeValidationReached(certificate, test.at); got != test.want {
				t.Fatalf("type validation reached = %v, want %v", got, test.want)
			}
			certificate.Authority = nil
			if DataTableColumnTypeValidationReached(certificate, test.at) {
				t.Fatal("missing source authority was accepted")
			}
		})
	}
}

func TestDataTableColumnOutputRequiresSourceAndDeclaration(t *testing.T) {
	texts := []string{"@MAIN", "#DIMS USER_OUT,1", `DT_RELEASE "d"`, `DT_CREATE "d"`, `DT_COLUMN_ADD "d","label",1`, `DT_COLUMN_NAMES "d",USER_OUT`, "RETURN"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
	certificate := CFGCertificate{Profile: EngineEmueraEM, Authority: engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)}
	for _, text := range texts[1:] {
		certificate.Nodes = append(certificate.Nodes, Node{Source: text})
	}
	const at = 4
	if !NewDataTableColumnOutputVerifier(certificate, "MAIN").Overflow(at, 1) {
		t.Fatal("valid source was rejected")
	}
	if NewDataTableColumnOutputVerifier(certificate, "MAIN").Overflow(at, 2) || NewDataTableColumnOutputVerifier(certificate, "OTHER").Overflow(at, 1) {
		t.Fatal("different output declaration was accepted")
	}
	certificate.Nodes[3].Source = `DT_COLUMN_ADD "d","different",1`
	if NewDataTableColumnOutputVerifier(certificate, "MAIN").Overflow(at, 1) {
		t.Fatal("modified source was accepted")
	}
}
