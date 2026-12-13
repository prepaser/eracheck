package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataConstructionMutationWithOutputSkipping(t *testing.T) {
	for _, test := range []struct {
		name, command string
		skip          int
	}{
		{"getnum skipped", `PRINTV GETNUM(USER_A,"key",++USER_X)`, 1},
		{"getnum active", `PRINTV GETNUM(USER_A,"key",++USER_X)`, 0},
		{"erdname skipped", `PRINTS ERDNAME(USER_A,0,++USER_X)`, 1},
		{"erdname active", `PRINTS ERDNAME(USER_A,0,++USER_X)`, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP %d\n%s\nSKIPDISP 0\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", test.skip, test.command)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 11) || !hasDiagnostic(result, "ERA146", 14) || hasDiagnostic(result, "ERA146", 17) {
				t.Fatalf("construction and cached paths are incorrect: %+v", result.Diagnostics)
			}
		})
	}
}

func TestMetadataConstructionWithLargeCFG(t *testing.T) {
	for _, test := range []struct {
		name             string
		branches, locals int
	}{
		{"few live facts", 12, 0},
		{"many live facts", 65, 70},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			var source strings.Builder
			source.WriteString("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\n")
			for i := range test.locals {
				fmt.Fprintf(&source, "#DIM USER_V%d\n", i)
			}
			source.WriteString("USER_X=1\nUSER_Z=0\n")
			for i := range test.locals {
				fmt.Fprintf(&source, "USER_V%d=1\n", i)
			}
			for range test.branches {
				source.WriteString("IF RAND:2\nPRINTL test\nENDIF\n")
			}
			for range 1000 {
				source.WriteString("PRINTL test\n")
			}
			source.WriteString("SKIPDISP 1\nPRINTV GETNUM(USER_A,\"key\",++USER_X)\nSKIPDISP 0\nIF USER_X==2\n")
			line := strings.Count(source.String(), "\n") + 1
			source.WriteString("PRINTV 1/USER_Z\nENDIF\n")
			for i := range test.locals {
				fmt.Fprintf(&source, "PRINTV USER_V%d\n", i)
			}
			source.WriteString("RETURN\n")
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source.String()), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", line) {
				t.Fatalf("missing construction path: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestRepeatedMetadataConstructionDoesNotAccumulateMutation(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nREPEAT 2\nPRINTV GETNUM(USER_A,\"key\",++USER_X)\nREND\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 11) {
		t.Fatalf("cached construction was applied on each loop iteration: %+v", result.Diagnostics)
	}
}

func TestMetadataConstructionWithLoadTimeReduction(t *testing.T) {
	for _, test := range []struct {
		name, command string
		skip          int
	}{
		{"getnum active", `PRINTV GETNUM(USER_A,"key",++USER_X)`, 0},
		{"getnum skipped", `PRINTV GETNUM(USER_A,"key",++USER_X)`, 1},
		{"erdname active", `PRINTS ERDNAME(USER_A,0,++USER_X)`, 0},
		{"erdname skipped", `PRINTS ERDNAME(USER_A,0,++USER_X)`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			config, err := frontend.LoadRuntimeConfig(root, "emuera-em")
			if err != nil || config.ReduceArgumentOnLoad != frontend.ReduceArgumentsYes {
				t.Fatalf("load-time reduction policy = %q, error %v", config.ReduceArgumentOnLoad, err)
			}
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP %d\n%s\nSKIPDISP 0\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", test.skip, test.command)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 11) || !hasDiagnostic(result, "ERA146", 14) {
				t.Fatalf("load-time construction state is incorrect: %+v", result.Diagnostics)
			}
		})
	}
}
