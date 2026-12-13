package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestGameBaseDefaultCharacterFeedsCertifiedExistingDiagnostics(t *testing.T) {
	dir := t.TempDir()
	mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
	mustWriteFile(t, filepath.Join(dir, "CSV", "GameBase.csv"), []byte("\ufeff最初からいるキャラ,2\n"), 0o600)
	source := `@MAIN
IF GAMEBASE_DEFAULTCHARA != 2
  PRINTL unreachable
ENDIF
LOCAL = 1 / (GAMEBASE_DEFAULTCHARA - 2)
RETURN
@USER_INDEX
#DIM VALUES, 2
LOCAL = VALUES:GAMEBASE_DEFAULTCHARA
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)

	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA200", 3) || !hasDiagnostic(result, "ERA146", 5) ||
			!hasDiagnostic(result, "ERA138", 9) {
			t.Fatalf("engine %s diagnostics: %#v", engine, result.Diagnostics)
		}
	}
}

func TestGameBaseDefaultCharacterRequiresUniqueValidEvidence(t *testing.T) {
	for _, source := range []string{
		"",
		"最初からいるキャラ,invalid\n",
		"最初からいるキャラ,2\n最初からいるキャラ,3\n",
	} {
		dir := t.TempDir()
		if source != "" {
			mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
			mustWriteFile(t, filepath.Join(dir, "CSV", "GameBase.csv"), []byte(source), 0o600)
		}
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\nIF GAMEBASE_DEFAULTCHARA != 2\nPRINTL maybe\nENDIF\n"), 0o600)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA200", 2) || hasDiagnostic(result, "ERA200", 3) {
			t.Fatalf("invalid GameBase evidence produced ERA200: %#v", result.Diagnostics)
		}
	}
}

func TestGameBaseDefaultCharacterPreservesNumericField(t *testing.T) {
	for _, test := range []struct {
		name, field, divisor string
		want                 bool
	}{
		{"negative comment", "-1 ; note", "GAMEBASE_DEFAULTCHARA + 1", false},
		{"spaced comment", " 2 ; note", "GAMEBASE_DEFAULTCHARA - 2", false},
		{"negative", "-1", "GAMEBASE_DEFAULTCHARA + 1", true},
		{"positive comment", "2 ; note", "GAMEBASE_DEFAULTCHARA - 2", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustMkdir(t, filepath.Join(dir, "CSV"), 0o755)
			mustWriteFile(t, filepath.Join(dir, "CSV", "GameBase.csv"), []byte("\ufeff最初からいるキャラ,"+test.field+"\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\nLOCAL = 1 / ("+test.divisor+")\nRETURN\n"), 0o600)
			for _, engine := range []string{"common", testEngineEM, testEngine1824} {
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 2); got != test.want {
					t.Errorf("%s: ERA146 = %v, want %v: %+v", engine, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}
