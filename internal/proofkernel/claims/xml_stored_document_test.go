package claims

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestStoredXMLVerifierTracksContentAndSource(t *testing.T) {
	for _, test := range []struct {
		name, middle, want string
		known              bool
	}{
		{"unchanged", `USER_N=1`, `<r><old/></r>`, true},
		{"other release", `XML_RELEASE "other"`, `<r><old/></r>`, true},
		{"set root", `XML_SET_BYNAME "d","/r","<new/>",0,2`, `<r><new/></r>`, true},
		{"append root", `XML_ADDNODE_BYNAME "d","/r","<new/>"`, `<r><old/><new/></r>`, true},
		{"other mutation may fail", `XML_ADDATTRIBUTE_BYNAME "other","/r","a b","v"`, ``, false},
		{"nested mutation", `USER_N=ABS(XML_RELEASE("d"))`, ``, false},
		{"unknown path", `XML_SET_BYNAME "d","/r/old","x",0,1`, ``, false},
		{"released", `XML_RELEASE "d"`, ``, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@MAIN", `XML_RELEASE "d"`, `XML_DOCUMENT "d","<r><old/></r>"`, test.middle, `XML_GET_BYNAME "d","/r"`, "RETURN"}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
			authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("source function unavailable")
			}
			verifier := NewXMLStoredDocumentVerifier(function.CFG, "MAIN")
			got, known := verifier.Document(3, "d")
			if got != test.want || known != test.known {
				t.Fatalf("document = %q, %v; want %q, %v", got, known, test.want, test.known)
			}
			lines[2].Text = `XML_DOCUMENT "d","<different/>"`
			if _, known := verifier.Document(3, "d"); known {
				t.Fatal("changed source remained certified")
			}
		})
	}
}
