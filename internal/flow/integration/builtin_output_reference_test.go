package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinOutputUsesWholeArray(t *testing.T) {
	for _, tc := range []struct {
		name, commands, index string
		want                  bool
	}{
		{"table output", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_TOXML \"d\",USER_S:1", "0", false},
		{"table missing", "DT_RELEASE \"d\"\nDT_TOXML \"d\",USER_S:1", "0", true},
		{"table expression", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nRESULTS '= DT_TOXML(\"d\",USER_S:1)", "0", false},
		{"table sibling", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_TOXML \"d\",USER_S:1", "1", true},
		{"xml output", "XML_GET \"<root/>\",\"/root\",USER_S:1,4", "0", false},
		{"xml sibling", "XML_GET \"<root/>\",\"/root\",USER_S:1,4", "1", true},
		{"xml empty", "XML_GET \"<root/>\",\"/missing\",USER_S:1,4", "0", true},
		{"xml missing document", "XML_RELEASE \"doc\"\nXML_GET_BYNAME \"doc\",\"/root\",USER_S:1,4", "0", true},
		{"xml by name", "XML_RELEASE \"doc\"\nXML_DOCUMENT \"doc\",\"<root/>\"\nXML_GET_BYNAME \"doc\",\"/root\",USER_S:1,4", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\n#DIMS USER_S,2\nUSER_S:" + tc.index + " '= \"before\"\n" + tc.commands + "\nIF USER_S:" + tc.index + "==\"before\"\nPRINTL branch\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			line := 5 + strings.Count(tc.commands, "\n")
			if got := hasDiagnostic(result, "ERA200", line); got != tc.want {
				t.Fatalf("ERA200 = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}
