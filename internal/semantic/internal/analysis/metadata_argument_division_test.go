package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataVariableSelectorsAreNotEvaluated(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_T, 2\n#DIM USER_N\nUSER_N = GETNUM(USER_T:(1 / 0), \"KEY\")\nUSER_N = ERDNAME(USER_T:(1 / 0), 0)\nUSER_N = GETNUM(USER_T, \"KEY\" + TOSTR(1 / 0))\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	divisions := 0
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA146" {
			divisions++
		}
	}
	if divisions != 1 {
		t.Fatalf("metadata division diagnostics = %d, want one for the evaluated key", divisions)
	}
}

func TestMetadataVariableSelectorsAreNotEvaluatedDuringReduction(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_T, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@F(ARG:GETNUM(USER_T:(1 / 0), \"KEY\"))\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE = GETNUM(USER_T:(1 / 0), \"KEY\")\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA170" || candidate.Code == "ERA176" && candidate.At.Line == 1 {
			t.Fatalf("metadata selector was evaluated during reduction: %#v", candidate)
		}
	}
}

func TestMetadataOptionalDimensionAcceptsInitialGlobalScalar(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "ITEM.csv"), []byte("0,KEY,0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_DIM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@F(ARG = GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 1 {
			t.Fatalf("initial global metadata dimension was rejected: %#v", candidate)
		}
	}
}

func TestMetadataSelectorFlowSkipsOnlyNestedExpression(t *testing.T) {
	root := t.TempDir()
	source := "@MUTATE\n#FUNCTION\nRETURNF 1\n@MAIN\n#DIM USER_N\nUSER_N = GETNUM(USER_T:MUTATE(), \"KEY\") + MUTATE()\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	var mutate []model.ExpressionReference
	for _, reference := range result.Expressions {
		if reference.Target == "MUTATE" {
			mutate = append(mutate, reference)
		}
	}
	if len(mutate) != 2 || mutate[0].Flow || !mutate[1].Flow {
		t.Fatalf("metadata nested/live flow = %#v", mutate)
	}
}
