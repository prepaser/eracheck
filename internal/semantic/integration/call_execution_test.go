package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestConstantExpressionExcludesSkippedCalls(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n" +
		"#DIM CONST USER_ZERO = 0\n" +
		"#DIM USER_RESULT\n" +
		"#DIM USER_TARGET\n" +
		"USER_RESULT = USER_ZERO && VARSETEX(\"USER_TARGET\", 1, , 0, 1)\n" +
		"USER_RESULT = USER_ZERO && XML_REPLACE(\"missing\", \"[\")\n" +
		"USER_RESULT = 1 && XML_REPLACE(\"missing\", \"[\")\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	want := map[int]string{5: "VARSETEX", 6: "XML_REPLACE", 7: "XML_REPLACE"}
	seen := make(map[int]bool, len(want))
	for _, ref := range result.Expressions {
		if ref.Target == "VARSETEX" || ref.Target == "XML_REPLACE" {
			if expected, ok := want[ref.At.Line]; !ok || ref.Target != expected {
				t.Errorf("unexpected call reference: %#v", ref)
				continue
			}
			seen[ref.At.Line] = true
			if ref.At.Line != 7 && !ref.Excluded {
				t.Errorf("call at line %d was not excluded: %#v", ref.At.Line, ref)
			}
			if ref.At.Line == 7 && ref.Excluded {
				t.Errorf("live call at line 7 was excluded: %#v", ref)
			}
		}
	}
	for line, target := range want {
		if !seen[line] {
			t.Errorf("missing %s call at line %d: %#v", target, line, result.Expressions)
		}
	}
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA178" && (check.Candidate.At.Line == 5 || check.Candidate.At.Line == 6) {
			t.Errorf("skipped-call runtime check remained: %#v", check)
		}
	}
}
