package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCultureSensitiveLabelEdges(t *testing.T) {
	for _, test := range []struct {
		name, source string
		liveLine     int
	}{
		{"goto", "@MAIN\nGOTO item\nPRINTL dead\n$item\nPRINTL live\nRETURN\n", 5},
		{"form", "@MAIN\nGOTOFORM item\nPRINTL dead\n$item\nPRINTL live\nRETURN\n", 5},
		{"dynamic", "@MAIN(ARGS:0)\nGOTOFORM %ARGS%\nPRINTL dead\n$item\nPRINTL live\nRETURN\n", 5},
		{"possible", "@MAIN\nGOTO İTEM\nPRINTL dead\n$item\nPRINTL live\nRETURN\n", 5},
		{"try", "@MAIN\nTRYGOTO item\nRETURN\n$item\nPRINTL live\nRETURN\n", 5},
		{"tryform", "@MAIN\nTRYGOTOFORM item\nRETURN\n$item\nPRINTL live\nRETURN\n", 5},
		{"catch", "@MAIN\nTRYCGOTO item\nCATCH\nRETURN\nENDCATCH\nRETURN\n$item\nPRINTL live\nRETURN\n", 8},
		{"catchform", "@MAIN\nTRYCGOTOFORM item\nCATCH\nRETURN\nENDCATCH\nRETURN\n$item\nPRINTL live\nRETURN\n", 8},
		{"trylist", "@MAIN\nTRYGOTOLIST\nFUNC İTEM\nENDFUNC\nRETURN\n$item\nPRINTL live\nRETURN\n", 7},
	} {
		for _, engine := range []string{"emuera-1824", "common"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte("\ufeff"+test.source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				for _, diagnostic := range result.Diagnostics {
					start, end := 0, 0
					if at := strings.Index(diagnostic.Message, "lines "); at >= 0 {
						_, _ = fmt.Sscanf(diagnostic.Message[at:], "lines %d-%d", &start, &end)
					}
					if diagnostic.Code == "ERA101" || diagnostic.Code == "ERA200" && start <= test.liveLine && test.liveLine <= end {
						t.Fatalf("reachable label rejected: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestCultureSensitiveLabelReferenceCertainty(t *testing.T) {
	for _, test := range []struct {
		engine, label, target string
		missing               bool
	}{
		{"emuera-1824", "item", "İTEM", false},
		{"common", "item", "İTEM", false},
		{"emuera-em", "item", "İTEM", true},
		{"emuera-1824", "item", "item", false},
		{"emuera-1824", "item", "OTHER", true},
	} {
		root := t.TempDir()
		source := "@MAIN\nGOTO " + test.target + "\n$" + test.label + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("\ufeff"+source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
		if err != nil {
			t.Fatal(err)
		}
		if got := hasDiagnostic(result, "ERA101", 2); got != test.missing {
			t.Fatalf("%s %q -> %q: %+v", test.engine, test.target, test.label, result.Diagnostics)
		}
	}
}

func TestCultureSensitiveDynamicLabelPrefix(t *testing.T) {
	for _, test := range []struct {
		engine, prefix string
		missing        bool
	}{
		{"emuera-1824", "İTEM_", false},
		{"common", "İTEM_", false},
		{"emuera-em", "İTEM_", true},
		{"emuera-1824", "OTHER_", true},
	} {
		root := t.TempDir()
		source := "\ufeff@MAIN\nTRYGOTOLIST\nFUNC " + test.prefix + "{ARGS}\nENDFUNC\nRETURN\n$item_A\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, World: "closed"})
		if err != nil {
			t.Fatal(err)
		}
		if got := hasDiagnostic(result, "ERA204", 3); got != test.missing {
			t.Fatalf("%s %q: %+v", test.engine, test.prefix, result.Diagnostics)
		}
	}
}

func TestExactLabelPolicy(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\nGOTO ITEM\n$item\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	for _, engine := range []string{"emuera-1824", "emuera-em", "common"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA101", 2) {
			t.Fatalf("%s: exact case mismatch was not reported: %+v", engine, result.Diagnostics)
		}
	}
}
