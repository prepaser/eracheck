package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterTemplateContractsReportOnlyGuaranteedLiteralAbsence(t *testing.T) {
	root := t.TempDir()
	writeTemplateFile(t, filepath.Join(root, "CSV", "Chara0.csv"), "NO,1\nCFLAG,0,0\n")
	writeTemplateFile(t, filepath.Join(root, "emuera.config"), "\ufeffSPキャラを使用する:YES\n")
	writeTemplateFile(t, filepath.Join(root, semanticTestFile), `@MAIN
#DIM N
#DIM CONST MISSING = 2
ADDCHARA 1
ADDCHARA 2
ADDCHARA MISSING
ADDSPCHARA 2
N = CSVNAME(1)
N = CSVNAME(2)
N = CSVBASE(2, 0)
N = CSVNAME(MISSING)
`)

	got := analyzeTemplateCandidates(t, root)
	want := map[int]string{
		5: "ERA156", 6: "ERA156", 7: "ERA156", 9: "ERA178", 10: "ERA178", 11: "ERA178",
	}
	if len(got) != len(want) {
		t.Fatalf("template diagnostics = %#v", got)
	}
	for line, code := range want {
		if got[line] != code {
			t.Fatalf("line %d = %q, want %q; diagnostics = %#v", line, got[line], code, got)
		}
	}
}

func TestCharacterTemplateContractsRespectSPAndCatalogUncertainty(t *testing.T) {
	for _, test := range []struct {
		name      string
		config    string
		csv       string
		source    string
		want      map[int]string
		ambiguous bool
	}{
		{
			name: "disabled avoids duplicate template diagnostics", config: "\ufeffSPキャラを使用する:NO\n", csv: "NO,1\n",
			source: "@MAIN\n#DIMS S\nADDSPCHARA 2\nS '= CSVNAME(2, 1)\n",
			want:   map[int]string{3: "ERA156", 4: "ERA178"},
		},
		{
			name: "unknown does not prove SP template absence", config: "\ufeffSPキャラを使用する:YES\n", csv: "NO,1\n", ambiguous: true,
			source: "@MAIN\n#DIMS S\nADDSPCHARA 2\nS '= CSVNAME(2, 1)\n",
			want:   map[int]string{},
		},
		{
			name: "ambiguous normal lookup stays silent", config: "\ufeffSPキャラを使用する:YES\n", csv: "NO,1\nCFLAG,0,0\nENDCHR,1\nNO,2\nCFLAG,0,1\n", ambiguous: true,
			source: "@MAIN\n#DIMS S\nADDCHARA 2\nS '= CSVNAME(2)\n",
			want:   map[int]string{},
		},
		{
			name: "enabled lookup follows duplicate NO runtime behavior", config: "\ufeffSPキャラを使用する:YES\n", csv: "NO,1\nCFLAG,0,0\nENDCHR,1\nNO,2\nCFLAG,0,1\n",
			source: "@MAIN\n#DIMS S\nADDSPCHARA 1\nS '= CSVNAME(2)\n",
			want:   map[int]string{4: "ERA178"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeTemplateFile(t, filepath.Join(root, "CSV", "Chara.csv"), test.csv)
			writeTemplateFile(t, filepath.Join(root, "emuera.config"), test.config)
			if test.ambiguous {
				writeTemplateFile(t, filepath.Join(root, "EMUERA.CONFIG"), strings.Replace(test.config, ":YES", ":NO", 1))
			}
			writeTemplateFile(t, filepath.Join(root, semanticTestFile), test.source)
			got := analyzeTemplateCandidates(t, root)
			if len(got) != len(test.want) {
				t.Fatalf("template diagnostics = %#v, want %#v", got, test.want)
			}
			for line, code := range test.want {
				if got[line] != code {
					t.Fatalf("line %d = %q, want %q; diagnostics = %#v", line, got[line], code, got)
				}
			}
		})
	}
}

func TestCharacterTemplateContractsStaySilentWithoutCSVRoot(t *testing.T) {
	root := t.TempDir()
	writeTemplateFile(t, filepath.Join(root, semanticTestFile), `@MAIN
#DIM N
#DIMS S
ADDCHARA 9
N = CSVBASE(9, 0)
S '= CSVNAME(9)
`)
	if got := analyzeTemplateCandidates(t, root); len(got) != 0 {
		t.Fatalf("template diagnostics without CSV root = %#v", got)
	}
}

func TestCharacterCommandRuntimeEffectsRequireDefiniteTemplates(t *testing.T) {
	root := t.TempDir()
	writeTemplateFile(t, filepath.Join(root, "CSV", "Chara.csv"), "NO,1\nCFLAG,0,0\n")
	writeTemplateFile(t, filepath.Join(root, semanticTestFile), "@MAIN\nADDCHARA 1, 1\nADDCHARA FLAG:0\nADDCHARA 9\n")
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if len(result.RuntimeEffects) != 3 {
		t.Fatalf("runtime effects = %#v; loader = %#v", result.RuntimeEffects, loaded.Project.LoaderFacts())
	}
	want := []model.RuntimeEffectStatus{
		model.RuntimeEffectCertified, model.RuntimeEffectUnknown, model.RuntimeEffectRejected,
	}
	for i, effect := range result.RuntimeEffects {
		if effect.Status != want[i] {
			t.Fatalf("effect %d = %#v, want %v; loader = %#v", i, effect, want[i], loaded.Project.LoaderFacts())
		}
	}
}

func analyzeTemplateCandidates(t *testing.T, root string) map[int]string {
	t.Helper()
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	got := map[int]string{}
	for _, check := range result.RuntimeChecks {
		result.Candidates = append(result.Candidates, check.Candidate)
	}
	for _, candidate := range result.Candidates {
		if strings.Contains(candidate.Message, "missing character template") ||
			strings.Contains(candidate.Message, "SP character compatibility is disabled") ||
			strings.Contains(candidate.Message, "SP character lookup while compatibility is disabled") {
			if _, duplicate := got[candidate.At.Line]; duplicate {
				t.Fatalf("duplicate template diagnostic at line %d: %#v", candidate.At.Line, result.Candidates)
			}
			got[candidate.At.Line] = candidate.Code
		}
	}
	return got
}

func writeTemplateFile(t *testing.T, path, source string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAmbiguousCharacterDecodingsReportOnlyAbsentIDs(t *testing.T) {
	root := t.TempDir()
	writeTemplateFile(t, filepath.Join(root, "CSV", "Chara.csv"), "NO,1\n; \xb0\xa1\n")
	writeTemplateFile(t, filepath.Join(root, semanticTestFile), "@MAIN\nADDCHARA 1\nADDCHARA 2\n")
	got := analyzeTemplateCandidates(t, root)
	if len(got) != 1 || got[3] != "ERA156" {
		t.Fatalf("template diagnostics = %#v", got)
	}
}
