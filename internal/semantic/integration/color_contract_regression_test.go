package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestColorNameContractsFollowRuntimeProfile(t *testing.T) {
	for _, test := range []struct {
		engine  string
		invalid bool
	}{
		{engine: "emuera-em"},
		{engine: "common"},
		{engine: "emuera-1824", invalid: true},
	} {
		root := t.TempDir()
		source := "@MAIN\nSETCOLORBYNAME RebeccaPurple\nSETBGCOLORBYNAME RebeccaPurple\nRETURN\n"
		if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: test.engine})
		if err != nil {
			t.Fatal(err)
		}
		result := semantic.Analyze(loaded.Project, model.Config{Engine: test.engine})
		invalid := map[int]bool{}
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA156" && (candidate.At.Line == 2 || candidate.At.Line == 3) {
				invalid[candidate.At.Line] = true
			}
		}
		for _, line := range []int{2, 3} {
			if invalid[line] != test.invalid {
				t.Errorf("engine %q RebeccaPurple at line %d invalid = %v, want %v: %#v", test.engine, line, invalid[line], test.invalid, result.Candidates)
			}
		}
	}
}

func TestHTMLColorContractsIncludeRuntimeNames(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM N\nN = HTML_STRINGLEN(\"<font color='rebeccapurple'>x</font>\")\nN = HTML_STRINGLEN(\"<font color='GradientInactiveCaption'>x</font>\")\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, check := range result.RuntimeChecks {
		result.Candidates = append(result.Candidates, check.Candidate)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" && candidate.At.Line <= 4 {
			t.Fatalf("runtime color was rejected: %#v", result.Candidates)
		}
	}
}
