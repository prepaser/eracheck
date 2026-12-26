package claims

import (
	"strings"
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

func TestStoredXMLVerifierKeysAndBranches(t *testing.T) {
	for _, test := range []struct {
		name, key, initial, middle, want string
		known                            bool
	}{
		{"numeric key", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, "", "<r/>", true},
		{"numeric and string alias", "1", `XML_RELEASE "1"
XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE "1"`, "", false},
		{"numeric mutation", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `XML_ADDNODE 1,"/r","<v/>"`, "<r><v/></r>", true},
		{"leading zero is distinct", "01", `XML_RELEASE "01"
XML_DOCUMENT "01","<r/>"`, `XML_RELEASE 1`, "<r/>", true},
		{"unknown branch preserves", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `IF RAND:2
PRINTL example
ENDIF`, "<r/>", true},
		{"conditional release", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `IF RAND:2
XML_RELEASE "1"
ENDIF`, "", false},
		{"disjoint proven mutation", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 2
XML_DOCUMENT "2","<s/>"
XML_ADDNODE_BYNAME "2","/s","<v/>"`, "<r/>", true},
		{"disjoint numeric mutation", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 2
XML_DOCUMENT 2,"<s/>"
XML_ADDNODE 2,"/s","<v/>"`, "<r/>", true},
		{"disjoint mutation may fail", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 2
XML_DOCUMENT 2,"<s/>"
XML_ADDNODE_BYNAME "2","/s","<"`, "", false},
		{"reference is not key", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `XML_SET USER_DOC,"/r","<v/>",0,2`, "", false},
		{"nested release invalidates", "1", `XML_RELEASE 1
XML_DOCUMENT 1,"<r/>"`, `USER_N=XML_RELEASE(1)`, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n" + test.initial + "\n" + test.middle + "\nXML_GET 1,\"/r\"\nRETURN"
			var lines []proofsource.Line
			for text := range strings.SplitSeq(source, "\n") {
				if text == "" {
					continue
				}
				id := uint64(len(lines) + 1)
				lines = append(lines, proofsource.Line{ID: id, Line: uint32(id), EndLine: uint32(id), Text: text, Active: true})
			}
			catalog := newForExecutionTestCatalog(t, map[string][]proofsource.Line{"MAIN.ERB": lines})
			authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("source function unavailable")
			}
			at := -1
			for i, node := range function.CFG.Nodes {
				if node.Source == `XML_GET 1,"/r"` {
					at = i
				}
			}
			got, known := NewXMLStoredDocumentVerifier(function.CFG, "MAIN").Document(at, test.key)
			if got != test.want || known != test.known {
				t.Fatalf("document = %q, %v; want %q, %v", got, known, test.want, test.known)
			}
		})
	}
}
