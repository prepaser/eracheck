package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestDataTableOutputSchemaJoins(t *testing.T) {
	for _, test := range []struct {
		name  string
		body  []string
		limit string
		want  bool
	}{
		{"definite", []string{`DT_COLUMN_ADD "d","a",1`, `DT_COLUMN_ADD "d","b",1`}, "2", true},
		{"repeated", []string{`DT_COLUMN_ADD "d","a",1`, `DT_COLUMN_ADD "d","A",1`}, "2", false},
		{"automatic and han", []string{`DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","名",1`}, "2", true},
		{"han with distinct ascii suffix", []string{`DT_COLUMN_ADD "d","名A",1`, `DT_COLUMN_ADD "d","名",1`}, "2", true},
		{"han with different ascii position", []string{`DT_COLUMN_ADD "d","名A",1`, `DT_COLUMN_ADD "d","A名",1`}, "2", true},
		{"ascii punctuation distinct", []string{`DT_COLUMN_ADD "d","A-B",1`, `DT_COLUMN_ADD "d","A_B",1`}, "2", true},
		{"automatic and duplicate", []string{`DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","Column1",1`}, "2", false},
		{"named type", []string{`DT_COLUMN_ADD "d","a","int64"`, `DT_COLUMN_ADD "d","b","string"`}, "2", true},
		{"invalid named type", []string{`DT_COLUMN_ADD "d","a","INT64"`, `DT_COLUMN_ADD "d","b",1`}, "2", false},
		{"different alternatives", []string{"IF ARG", `DT_COLUMN_ADD "d","a",1`, "ELSE", `DT_COLUMN_ADD "d","b",1`, "ENDIF", `DT_COLUMN_ADD "d","c",1`}, "2", true},
		{"possibly duplicate", []string{"IF ARG", `DT_COLUMN_ADD "d","a",1`, "ELSE", `DT_COLUMN_ADD "d","b",1`, "ENDIF", `DT_COLUMN_ADD "d","a",1`}, "2", false},
		{"optional column", []string{"IF ARG", `DT_COLUMN_ADD "d","a",1`, "ENDIF", `DT_COLUMN_ADD "d","b",1`}, "2", false},
		{"unknown call", []string{`DT_COLUMN_ADD "d","a",1`, "CALL UNKNOWN", `DT_COLUMN_ADD "d","b",1`}, "2", false},
		{"remove", []string{`DT_COLUMN_ADD "d","a",1`, `DT_COLUMN_ADD "d","b",1`, `DT_COLUMN_REMOVE "d","b"`}, "2", false},
		{"release", []string{`DT_COLUMN_ADD "d","a",1`, `DT_COLUMN_ADD "d","b",1`, `DT_RELEASE "d"`}, "2", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@MAIN", "#DIMS USER_OUT," + test.limit, `DT_RELEASE "d"`, `DT_CREATE "d"`}
			texts = append(texts, test.body...)
			texts = append(texts, `DT_COLUMN_NAMES "d",USER_OUT`, "RETURN")
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
			certificate := CFGCertificate{Profile: EngineEmueraEM, Authority: engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)}
			for _, text := range texts[1:] {
				certificate.Nodes = append(certificate.Nodes, Node{Source: text})
			}
			at := len(certificate.Nodes) - 2
			if got := NewDataTableColumnOutputVerifier(certificate, "MAIN").Overflow(at, 2); got != test.want {
				t.Fatalf("overflow = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDataTableTypeValidationUsesSchemaAndConstruction(t *testing.T) {
	for _, test := range []struct {
		name, prior, call string
		want              bool
	}{
		{"fresh", "", `DT_COLUMN_ADD "d","target",0`, true},
		{"different column", `DT_COLUMN_ADD "d","other",1`, `DT_COLUMN_ADD "d","target",0`, true},
		{"default option", `DT_COLUMN_OPTIONS "d","id",DEFAULT,3`, `DT_COLUMN_ADD "d","target",0`, true},
		{"other table default", `DT_COLUMN_OPTIONS "other","id",DEFAULT,3`, `DT_COLUMN_ADD "d","target",0`, true},
		{"mutating scalar default", `DT_COLUMN_OPTIONS "d","id",DEFAULT,++USER_N`, `DT_COLUMN_ADD "d","target",0`, true},
		{"nested schema mutation", `DT_COLUMN_OPTIONS "d","id",DEFAULT,DT_RELEASE("d")`, `DT_COLUMN_ADD "d","target",0`, false},
		{"default unknown call", `DT_COLUMN_OPTIONS "d","id",DEFAULT,USER_UNKNOWN()`, `DT_COLUMN_ADD "d","target",0`, false},
		{"same column", `DT_COLUMN_ADD "d","TARGET",1`, `DT_COLUMN_ADD "d","target",0`, false},
		{"automatic and next", `DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","Column2",0`, true},
		{"automatic duplicate", `DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","Column1",0`, false},
		{"construction failure", "", `DT_COLUMN_ADD "d","target",0,1/0`, false},
		{"safe tail", "", `DT_COLUMN_ADD "d","target",0,(1)`, true},
		{"omitted tail", "", `DT_COLUMN_ADD "d","target",0,`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@MAIN", `DT_RELEASE "d"`, `DT_CREATE "d"`}
			if test.prior != "" {
				texts = append(texts, test.prior)
			}
			texts = append(texts, test.call, "RETURN")
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
			certificate := CFGCertificate{Profile: EngineEmueraEM, Authority: engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)}
			for _, text := range texts[1:] {
				certificate.Nodes = append(certificate.Nodes, Node{Source: text})
			}
			verifier := NewDataTableColumnOutputVerifier(certificate, "MAIN")
			if got := verifier.TypeValidationReached(len(certificate.Nodes) - 2); got != test.want {
				t.Fatalf("type validation reached = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDataTableSchemaTrieJoin(t *testing.T) {
	base := dataTableSchemaSet(nil, 1, 3, dataTableSchema{kind: dataTableSchemaPresent, minimum: 1, names: []uint64{1}})
	left := dataTableSchemaSet(base, 1, 3, dataTableSchema{kind: dataTableSchemaPresent, minimum: 2, names: []uint64{3}})
	right := dataTableSchemaSet(base, 1, 3, dataTableSchema{kind: dataTableSchemaPresent, minimum: 2, names: []uint64{5}})
	left = dataTableSchemaSet(left, 5, 3, dataTableSchema{kind: dataTableSchemaMissing})
	joined := dataTableSchemaJoin(left, right, 3)
	if got := dataTableSchemaLookup(joined, 1, 3); got.kind != dataTableSchemaPresent || got.minimum != 2 || got.names[0] != 7 {
		t.Fatalf("joined table = %+v", got)
	}
	if got := dataTableSchemaLookup(joined, 5, 3); got.kind != dataTableSchemaUnknown {
		t.Fatalf("table missing on one path = %+v", got)
	}
	if got := dataTableSchemaLookup(base, 1, 3); got.minimum != 1 || got.names[0] != 1 {
		t.Fatalf("base table changed = %+v", got)
	}
}

func TestResourceCallHead(t *testing.T) {
	for _, test := range []struct {
		head string
		want bool
	}{
		{"DT_COLUMN_ADD", true},
		{"変数", true},
		{"1/", false},
		{"first.second", false},
		{`DT_COLUMN_ADD "d",0,`, false},
	} {
		if got := runtimeMutationValidCallHead(test.head); got != test.want {
			t.Errorf("head %q valid = %v, want %v", test.head, got, test.want)
		}
	}
}

func TestDataTableOutputVerifierRejectsChangedLiveSource(t *testing.T) {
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
	verifier := NewDataTableColumnOutputVerifier(certificate, "MAIN")
	if !verifier.Overflow(4, 1) {
		t.Fatal("valid source was rejected")
	}
	lines[4].Text = `DT_COLUMN_ADD "d","id",1`
	if verifier.Overflow(4, 1) {
		t.Fatal("changed live source was accepted")
	}
}
