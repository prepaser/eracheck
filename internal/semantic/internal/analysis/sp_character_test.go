package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestSPCharacterCompatibilityRejectsOnlyExactDisabledUses(t *testing.T) {
	result := analyzeSPCharacterSource(t, "\ufeffSPキャラを使用する:NO\n", `@MAIN
#DIM N
#DIMS S
ADDSPCHARA 1
N = GETSPCHARA(1)
N = EXISTCSV(1, 1)
S '= CSVNAME(1, 1)
S '= CSVCALLNAME(1, 1)
S '= CSVNICKNAME(1, 1)
S '= CSVMASTERNAME(1, 1)
N = CSVBASE(1, 0, 1)
S '= CSVCSTR(1, 0, 1)
N = CSVABL(1, 0, 1)
N = CSVTALENT(1, 0, 1)
N = CSVMARK(1, 0, 1)
N = CSVEXP(1, 0, 1)
N = CSVRELATION(1, 0, 1)
N = CSVJUEL(1, 0, 1)
N = CSVEQUIP(1, 0, 1)
N = CSVCFLAG(1, 0, 1)
N = EXISTCSV(1, 0)
N = EXISTCSV(1, N)
N = GETCHARA(1, 1)
`)
	var got []string
	for _, candidate := range result.Candidates {
		if strings.Contains(candidate.Message, "SP character") {
			got = append(got, candidate.Code)
		}
	}
	if want := 17; len(got) != want {
		t.Fatalf("SP compatibility diagnostics = %#v, want %d; all = %#v", got, want, result.Candidates)
	}
	if got[0] != "ERA156" {
		t.Fatalf("ADDSPCHARA diagnostic = %q, want ERA156", got[0])
	}
	for _, code := range got[1:] {
		if code != "ERA178" {
			t.Fatalf("method diagnostic code = %q, want ERA178", code)
		}
	}
}

func TestSPCharacterCompatibilitySilencesUnknownAndEnabledSettings(t *testing.T) {
	source := "@MAIN\n#DIM N\nADDSPCHARA 1\nN = GETSPCHARA(1)\nN = EXISTCSV(1, 1)\n"
	for _, test := range []struct {
		name      string
		config    string
		ambiguous bool
	}{
		{name: "unknown", config: "\ufeffSPキャラを使用する:YES\n", ambiguous: true},
		{name: "enabled", config: "\ufeffSPキャラを使用する:YES\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSPCharacterSource(t, test.config, source, test.ambiguous)
			for _, candidate := range result.Candidates {
				if strings.Contains(candidate.Message, "SP character") {
					t.Fatalf("unexpected compatibility diagnostic: %#v", candidate)
				}
			}
		})
	}
}

func analyzeSPCharacterSource(t *testing.T, config, source string, ambiguous ...bool) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if config != "" {
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		if len(ambiguous) > 0 && ambiguous[0] {
			other := strings.Replace(config, ":YES", ":NO", 1)
			if err := os.WriteFile(filepath.Join(root, "EMUERA.CONFIG"), []byte(other), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, check := range result.RuntimeChecks {
		result.Candidates = append(result.Candidates, check.Candidate)
	}
	return result
}
