package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func analyzeFormalBindingFiles(t *testing.T, files map[string]string, engine string) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine})
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: engine})
}

func hasFormalBindingDiagnostic(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}

func hasFormalBindingMessage(result model.SemanticResult, code, part string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code && contains(candidate.Message, part) {
			return true
		}
	}
	return false
}

func TestPrivateVariableRuntimeNames(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{
		"globals.erh": "#DIM USER_GLOBAL\n",
		"main.erb":    "\ufeff@MAIN\n#DIM USER_GLOBAL\n#DIM RAND\n#DIM ABS\n#DIM ١VALUE\nRETURN\n",
	}, "emuera-em")
	if !hasFormalBindingMessage(result, "ERA170", "already used by a global variable") {
		t.Fatalf("missing private/global collision: %#v", result.Candidates)
	}
	if !hasFormalBindingMessage(result, "ERA170", "RAND") || !hasFormalBindingMessage(result, "ERA170", "ABS") {
		t.Fatalf("missing private reserved collisions: %#v", result.Candidates)
	}
	if !hasFormalBindingMessage(result, "ERA170", "١VALUE") {
		t.Fatalf("missing BMP digit diagnostic: %#v", result.Candidates)
	}
}

func TestFormalStorageBindingAndExtent(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name:  "undeclared",
			files: map[string]string{"main.erb": "@F(USER_PARAM:0)\nRETURN\n@MAIN\nRETURN\n"},
			want:  "references an undeclared variable",
		},
		{
			name:  "extent",
			files: map[string]string{"main.erb": "@F(USER_PARAM:2)\n#DIM USER_PARAM,2\nRETURN\n@MAIN\nRETURN\n"},
			want:  "outside its declared extent",
		},
		{
			name: "exact case",
			files: map[string]string{
				"emuera.config": "Ignore case:NO\n",
				"main.erb":      "@F(foo:0)\n#DIM Foo\nRETURN\n@MAIN\nRETURN\n",
			},
			want: "references an undeclared variable",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFormalBindingFiles(t, test.files, "emuera-em")
			if !hasFormalBindingMessage(result, "ERA176", test.want) {
				t.Fatalf("missing %s diagnostic: %#v", test.want, result.Candidates)
			}
		})
	}
	valid := analyzeFormalBindingFiles(t, map[string]string{
		"header.erh": "#DIM USER_GLOBAL,2\n",
		"main.erb":   "@F(USER_GLOBAL:1)\nRETURN\n@G(ARG:0, ARGS:0)\nRETURN\n@MAIN\nRETURN\n",
	}, "emuera-em")
	if hasFormalBindingMessage(valid, "ERA176", "undeclared variable") || hasFormalBindingMessage(valid, "ERA176", "outside its declared extent") {
		t.Fatalf("valid global/system formal rejected: %#v", valid.Candidates)
	}
}

func TestPrivateStorageKindNamesRemainValid(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFormalBindingFiles(t, map[string]string{
			"main.erb": "@F(VAR:1,VARS:0)\n#DIM VAR,2\n#DIMS VARS\n#DIM REF2D\nRETURN\n",
		}, engine)
		if hasFormalBindingDiagnostic(result, "ERA170") || hasFormalBindingDiagnostic(result, "ERA176") {
			t.Fatalf("%s rejected storage kind names: %#v", engine, result.Candidates)
		}
	}
}

func TestReadonlyBuiltinAvailabilityFollowsEngine(t *testing.T) {
	files := map[string]string{"main.erb": "@MAIN\n#DIM GAMEBASE_URL\nRETURN\n"}
	if result := analyzeFormalBindingFiles(t, files, "emuera-em"); !hasFormalBindingDiagnostic(result, "ERA170") {
		t.Fatalf("EM-only readonly variable was not reserved: %#v", result.Candidates)
	}
	if result := analyzeFormalBindingFiles(t, files, "emuera-1824"); hasFormalBindingDiagnostic(result, "ERA170") {
		t.Fatalf("legacy rejected unavailable readonly variable: %#v", result.Candidates)
	}
}

func TestASCIIFunctionHeaderIsLoaderError(t *testing.T) {
	result := analyzeFormalBindingFiles(t, map[string]string{"main.erb": "@1VALUE\nRETURN\n"}, "emuera-em")
	if !hasFormalBindingDiagnostic(result, "ERA050") {
		t.Fatalf("missing loader error: %#v", result.Candidates)
	}
	if hasFormalBindingDiagnostic(result, "ERA210") {
		t.Fatalf("ASCII function header retained informational diagnostic: %#v", result.Candidates)
	}
}
