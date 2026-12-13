package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestXMLGetReservedNamespacePrefix(t *testing.T) {
	for _, test := range []struct {
		name, document string
		invalid        bool
	}{
		{"reserved prefix", `<xmlns:a/>`, false},
		{"normal", `<a/>`, false},
		{"unbound", `<p:a/>`, true},
		{"invalid declaration", `<a xmlns:xmlns='u'/>`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nLOCAL = XML_GET(\"" + test.document + "\", \"/*\")\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA178", 2); got != test.invalid {
				t.Errorf("ERA178 = %v, want %v: %+v", got, test.invalid, result.Diagnostics)
			}
		})
	}
}
