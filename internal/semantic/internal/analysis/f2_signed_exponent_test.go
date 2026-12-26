package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSignedNondecimalExponentIsNotFoldedAsZero(t *testing.T) {
	for _, source := range []string{"0b1e-1", "0b1p-1", "0x1p-1", "1 + 0b1p-1"} {
		t.Run(source, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "main.erb")
			if err := os.WriteFile(path, []byte("@MAIN\nWHILE "+source+"\nWEND\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{})
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA157" {
					t.Fatalf("native-invalid exponent was folded as zero: %#v", candidate)
				}
			}
		})
	}
}

func TestSignedNondecimalExponentInitializerIsRejected(t *testing.T) {
	for _, source := range []string{"0b1e-1", "0b1p-1", "0x1p-1"} {
		t.Run(source, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM CONST USER_VALUE = " + source + "\n",
			})
			if !hasInitialValueCandidate(result, "ERA170", 1) {
				t.Fatalf("native-invalid initializer was accepted: %#v", result.Candidates)
			}
		})
	}
	for _, source := range []string{"1e-1", "0b1e+1", "0b1p+1", "0x1p+1"} {
		t.Run(source, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"global.erh": "#DIM CONST USER_VALUE = " + source + "\n",
			})
			if hasInitialValueCandidate(result, "ERA170", 1) {
				t.Fatalf("native-valid initializer was rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestSignedNondecimalExponentMetadataIsRejected(t *testing.T) {
	tests := []struct {
		name, source, code, message string
	}{
		{"dimension", "@MAIN\n#DIM USER_BAD, 0b1p-1\nRETURN\n", "ERA151", "dimension has an invalid numeric expression"},
		{"signed significand", "@MAIN\n#DIM USER_BAD, 0x+1p-1\nRETURN\n", "ERA151", "dimension has an invalid numeric expression"},
		{"dimension negative exponent digit", "@MAIN\n#DIM USER_BAD, 0b1p-2\nRETURN\n", "ERA151", "dimension has an invalid numeric expression"},
		{"dimension trailing exponent sign", "@MAIN\n#DIM USER_BAD, 0b1p-\nRETURN\n", "ERA151", "dimension has an invalid numeric expression"},
		{"ref dimension", "@MAIN\n#DIM REF USER_BAD, 0b1p-1\nRETURN\n", "ERA170", "REF dimension has an invalid numeric expression"},
		{"local size", "@MAIN\n#LOCALSIZE 0b1p-1\nRETURN\n", "ERA151", "size has an invalid numeric expression"},
		{"local size negative exponent digit", "@MAIN\n#LOCALSIZE 0b1p-2\nRETURN\n", "ERA151", "size has an invalid numeric expression"},
		{"local size trailing exponent sign", "@MAIN\n#LOCALSIZE 0b1p-\nRETURN\n", "ERA151", "size has an invalid numeric expression"},
		{"local string size", "@MAIN\n#LOCALSSIZE 1 + 0x1p-1\nRETURN\n", "ERA151", "size has an invalid numeric expression"},
		{"subname", "@BAD[0b1p-1]\nRETURN\n@MAIN\nRETURN\n", "ERA176", "function subname 1 has an invalid numeric expression"},
		{"formal subscript", "@BAD(ARG:0b1p-1)\nRETURN\n@MAIN\nRETURN\n", "ERA176", "function argument 1 subscript has an invalid numeric expression"},
		{"default", "@BAD(ARG=0b1p-1)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n", "ERA176", "default value for argument 1 has an invalid numeric expression"},
		{"formatted initializer", "@MAIN\n#DIMS CONST USER_BAD = @\"{0b1p-1}\"\nRETURN\n", "ERA170", "initializer has an invalid numeric expression"},
		{"formatted conditional initializer", "@MAIN\n#DIMS CONST USER_BAD = @\"\\@1?{0b1p-1}#ok\\@\"\nRETURN\n", "ERA170", "initializer has an invalid numeric expression"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSignedExponentSource(t, test.source)
			for _, candidate := range result.Candidates {
				if candidate.Code == test.code && strings.Contains(candidate.Message, test.message) {
					return
				}
			}
			t.Fatalf("missing %s %q: %#v", test.code, test.message, result.Candidates)
		})
	}
}

func TestSignedNondecimalExponentMetadataControlsRemainValid(t *testing.T) {
	result := analyzeSignedExponentSource(t, "@MAIN\n#DIM USER_BINARY, 0b1p+1\n#DIM USER_HEX, 0x1p+1\n#DIM USER_DECIMAL, 1e+1\n#DIMS CONST USER_RAW = \"0b1p-1\"\n#DIMS CONST USER_FORMAT = @\"{0b1p+1}\"\nRETURN\n")
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA151" && strings.Contains(candidate.Message, "invalid numeric expression") ||
			candidate.Code == "ERA170" && strings.Contains(candidate.Message, "invalid numeric expression") {
			t.Fatalf("valid metadata produced invalid numeric diagnostic: %#v", candidate)
		}
	}
}

func TestMetadataExpressionsRejectUnexpectedTrailingSource(t *testing.T) {
	result := analyzeSignedExponentSource(t, "@BAD(ARG=1 trailing)\nRETURN\n@MAIN\n#DIM USER_A, 1 trailing\n#LOCALSIZE 1 trailing\n#DIM USER_B = 1 trailing\n#DIMS USER_C = \"ok\" trailing\nRETURN\n")
	want := map[int]string{1: "ERA176", 4: "ERA151", 5: "ERA151", 6: "ERA170", 7: "ERA170"}
	for line, code := range want {
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.At.Line == line && candidate.Code == code && strings.Contains(candidate.Message, "unexpected trailing source")
		}
		if !found {
			t.Fatalf("missing %s on line %d: %#v", code, line, result.Candidates)
		}
	}
}

func analyzeSignedExponentSource(t *testing.T, source string) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelFull, Engine: "emuera-em"})
}
