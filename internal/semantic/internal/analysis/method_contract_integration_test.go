package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinMethodContractsKeepFixedSlotsAndReferences(t *testing.T) {
	declarations := []string{
		"#DIM USER_N",
		"#DIM USER_MODE",
		"#DIMS USER_OUT",
		"#DIMS USER_NAMES, 2",
		"#DIM USER_VALUES, 2",
		"#DIMS USER_REPL, 2 = \"x\", \"y\"",
		"#DIMS CONST USER_REPL_CONST, 2 = \"x\", \"y\"",
		"#DIMS USER_XML = \"<root><x/></root>\"",
		"#DIMS CONST USER_XML_CONST = \"<root><x/></root>\"",
	}
	cases := []struct {
		source string
		bad    bool
	}{
		{`USER_N = DT_ROW_ADD(1, "label", 0)`, true},
		{`USER_N = DT_ROW_SET("db", "bad", "label", 0)`, true},
		{`USER_N = DT_ROW_ADD("db", 1, 0)`, true},
		{`USER_N = DT_ROW_ADD("db", USER_NAMES, USER_VALUES, "bad")`, true},
		{`USER_N = DT_ROW_SET("db", 0, USER_NAMES, USER_VALUES, "bad")`, true},
		{`USER_N = DT_ROW_ADD("db", USER_NAMES, USER_VALUES, 0)`, false},
		{`USER_N = DT_ROW_SET("db", 0, USER_NAMES, USER_VALUES, 0)`, false},
		{`USER_N = DT_COLUMN_ADD("db", "label", 1, "bad")`, true},
		{`USER_N = DT_CELL_SET("db", 0, "label", "value", "bad")`, true},
		{`USER_N = XML_GET(1, 2)`, true},
		{`USER_N = XML_SET(1, "/root/x", "v", "bad")`, true},
		{`USER_N = DT_COLUMN_ADD("db", "label", 1, 0)`, false},
		{`USER_N = DT_CELL_SET("db", 0, "label", "value", 0)`, false},
		{`USER_N = XML_GET(1, "/root/x")`, false},
		{`USER_N = XML_GET(1, "/root/x", USER_NAMES)`, false},
		{`USER_N = XML_GET(1, "/root/x", 1, 1)`, false},
		{`USER_N = XML_SET(1, "/root/x", 1)`, true},
		{`USER_N = XML_SET(1, "/root/x", "v", 0)`, false},
		{`USER_OUT '= REPLACE("a", "a", "b", 0)`, false},
		{`USER_OUT '= REPLACE("a", "a", "b", USER_MODE)`, false},
		{`USER_OUT '= REPLACE("a", "a", USER_REPL:0, 1)`, false},
		{`USER_OUT '= REPLACE("a", "a", "b", "bad")`, true},
		{`USER_N = XML_SET(USER_XML_CONST, "/root/x", "v")`, true},
		{`USER_N = XML_REPLACE(USER_XML_CONST, "/root/x", "<y/>")`, true},
		{`USER_N = XML_SET(USER_XML, "/root/x", "v")`, false},
		{`USER_N = XML_REPLACE(USER_XML, "/root/x", "<y/>")`, false},
		{`USER_N = XML_REPLACE(1, "/root/x", "<y/>")`, false},
		{`USER_N = XML_REPLACE(1, "<y/>")`, false},
	}

	lines := append([]string{"@MAIN"}, declarations...)
	for _, test := range cases {
		lines = append(lines, test.source)
	}
	lines = append(lines, "RETURN")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	requireCleanSource(t, loaded)
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	got := make(map[int]int)
	for _, candidate := range result.Candidates {
		if candidate.Code != "ERA178" {
			t.Fatalf("unexpected diagnostic: %#v", result.Candidates)
		}
		got[candidate.At.Line]++
	}
	for index, test := range cases {
		line := len(declarations) + 2 + index
		if test.bad && got[line] != 1 || !test.bad && got[line] != 0 {
			t.Fatalf("line %d %q diagnostics=%d, want bad=%t: %#v", line, test.source, got[line], test.bad, result.Candidates)
		}
	}
}
