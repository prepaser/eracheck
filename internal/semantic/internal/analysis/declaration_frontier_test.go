package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestDeclarationFailureFrontier(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want, absent string
	}{
		{"reserved", "#DIM RESULT = SQRT(-1)\n", "ERA170", "ERA178"},
		{"omitted dimension", "#DIM USER_A, 2,,SQRT(-1)\n", "ERA151", "ERA178"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{"global.erh": test.source})
			if !hasInitialValueCandidate(result, test.want, 1) || hasInitialValueCandidate(result, test.absent, 1) {
				t.Fatalf("unexpected declaration diagnostics: %#v", result.Candidates)
			}
		})
	}
}

func TestAmbiguousLoadingOrderKeepsEarlierDeclarationFaults(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"a.erh": "#DIM USER_A, 0, USER_OTHER\n#DIM USER_B = SQRT(-1)\n",
		"b.erh": "#DIM USER_OTHER = 1\n",
	})
	if !hasInitialValueCandidate(result, "ERA151", 1) || !hasInitialValueCandidate(result, "ERA178", 2) {
		t.Fatalf("missing order-independent faults: %#v", result.Candidates)
	}
}

func TestInitializerConstructionPrecedesReduction(t *testing.T) {
	for _, test := range []struct {
		path, source string
		line         int
	}{
		{"main.erb", "@MAIN\n#DIM USER_A, 2 = 1/0, SQRT(\"x\")\nRETURN\n", 2},
		{"global.erh", "#DIM USER_A, 2 = 1/0, SQRT(\"x\")\n", 1},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{test.path: test.source})
		if !hasInitialValueCandidate(result, "ERA178", test.line) || hasInitialValueCandidate(result, "ERA170", test.line) {
			t.Fatalf("%s: unexpected initializer diagnostics: %#v", test.path, result.Candidates)
		}
	}
}

func TestDeclarationReductionStopsAtMethodFault(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#DIM USER_A, SQRT(-1), 1/0\n#DIM USER_B, 2 = SQRT(-1), 1/0\n#DIM USER_C, 1 + SQRT(-1), 1/0\nRETURN\n"})
	for _, line := range []int{2, 3, 4} {
		if !hasInitialValueCandidate(result, "ERA178", line) || hasInitialValueCandidate(result, "ERA151", line) || hasInitialValueCandidate(result, "ERA170", line) {
			t.Fatalf("unexpected reduction diagnostics at line %d: %#v; expressions: %#v", line, result.Candidates, result.Expressions)
		}
	}
}

func TestLogicalOperandIsRestructuredBeforeShortCircuit(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#DIM USER_A, 1 || SQRT(-1)\nRETURN\n"})
	if !hasInitialValueCandidate(result, "ERA178", 2) {
		t.Fatalf("missing operand restructuring fault: %#v", result.Candidates)
	}
	for _, variable := range result.Variables {
		if variable.Name == "USER_A" {
			t.Fatalf("failed declaration was registered: %#v", variable)
		}
	}
}

func TestNonFoldableDeclarationMethodRestructuresArguments(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#DIM USER_A = RAND(0)\n#DIM USER_B = RAND(1/0)\nRETURN\n"})
	if !hasInitialValueCandidate(result, "ERA170", 2) || hasInitialValueCandidate(result, "ERA178", 2) || !hasInitialValueCandidate(result, "ERA170", 3) || hasInitialValueCandidate(result, "ERA178", 3) {
		t.Fatalf("unexpected non-foldable method diagnostics: %#v", result.Candidates)
	}
}

func TestEventLocalSizeSkipsExpression(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@EVENTFIRST\n#LOCALSIZE SQRT(-1)\nRETURN\n"})
	if !hasInitialValueCandidate(result, "ERA182", 2) || hasInitialValueCandidate(result, "ERA178", 2) {
		t.Fatalf("unexpected event local size diagnostics: %#v", result.Candidates)
	}
}

func TestDeclarationUsesBuiltinBeforeFunctionLabels(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#DIM USER_A = SQRT(-1)\nPRINTV SQRT(-1)\n@SQRT(ARG)\n#FUNCTION\nRETURNF ARG\n"})
	if !hasInitialValueCandidate(result, "ERA178", 2) || hasInitialValueCandidate(result, "ERA178", 3) {
		t.Fatalf("unexpected builtin resolution diagnostics: %#v", result.Candidates)
	}
}

func TestSavedCharacterDeclarationRequiresBinaryFormat(t *testing.T) {
	for _, test := range []struct {
		setting string
		want    bool
	}{{"NO", true}, {"YES", false}} {
		result := analyzeInitialValueFiles(t, map[string]string{
			"emuera.config": "Use the binary format for saving data:" + test.setting + "\n",
			"global.erh":    "#DIM SAVEDATA CHARADATA USER_A\n",
		})
		if got := hasInitialValueCandidate(result, "ERA170", 1); got != test.want {
			t.Fatalf("binary save %s: ERA170 = %v, candidates: %#v", test.setting, got, result.Candidates)
		}
	}
}

func TestUnknownBinarySaveRetainsReachedExpressions(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM SAVEDATA CHARADATA USER_A, GETBIT(2,1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	loader := loaded.Project.LoaderFacts()
	loader.Runtime.SystemSaveInBinary = model.TriUnknown
	result := Analyze(loaded.Project.WithLoaderFacts(loader), model.Config{Engine: "emuera-em"})
	for _, global := range result.Globals {
		if global.Name == "USER_A" {
			t.Fatalf("uncertain declaration was registered: %#v", global)
		}
	}
	for _, reference := range result.Expressions {
		if reference.Target == "GETBIT" {
			return
		}
	}
	t.Fatalf("reached expression was discarded: %#v", result.Expressions)
}

func TestDeclarationConstructionAndNullFrontiers(t *testing.T) {
	for _, tc := range []struct{ source, want, absent string }{
		{`#DIM USER_A = ("x" - 1) + SQRT(1)`, "ERA170", "ERA178"},
		{`#DIM USER_A = ("x" - 1) + SQRT("x")`, "ERA170", "ERA178"},
		{`#DIM USER_A = SQRT("x") + USER_MISSING`, "ERA178", "ERA170"},
		{`#DIM USER_A = USER_MISSING + SQRT("x")`, "ERA170", "ERA178"},
		{`#DIM USER_A, 3 = SQRT(-1),,2`, "ERA178", "ERA170"},
		{`#DIM USER_A, 3 = 1,,SQRT("x")`, "ERA178", "ERA170"},
		{`#DIM USER_A, 3 = 1,,2`, "ERA170", "ERA178"},
		{`#DIM REF USER_A,,SQRT(-1)`, "ERA178", "ERA213"},
		{`#DIM REF USER_A,,SQRT(0)`, "ERA213", "ERA178"},
	} {
		t.Run(tc.source, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{"global.erh": tc.source + "\n"})
			if !hasInitialValueCandidate(result, tc.want, 1) || hasInitialValueCandidate(result, tc.absent, 1) {
				t.Fatalf("candidates = %#v", result.Candidates)
			}
		})
	}
}

func TestPrivateConstructionStopsBeforeLaterMethod(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#DIM USER_A = (\"x\" - 1) + SQRT(\"x\")\nRETURN\n"})
	if !hasInitialValueCandidate(result, "ERA170", 2) || hasInitialValueCandidate(result, "ERA178", 2) {
		t.Fatalf("unexpected construction diagnostics: %#v", result.Candidates)
	}
}

func TestLocalSizeAdmissionRequiresNumericKnownValue(t *testing.T) {
	for _, source := range []string{`"x"`, `"x" - 1`, `LOG(1)`} {
		t.Run(source, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@MAIN\n#LOCALSIZE " + source + "\n#LOCALSIZE 2\nRETURN\n"})
			if hasInitialValueCandidate(result, "ERA185", 3) {
				t.Fatalf("uncommitted size reported duplicate: %#v", result.Candidates)
			}
			if source != `LOG(1)` && !hasInitialValueCandidate(result, "ERA151", 2) {
				t.Fatalf("invalid size not diagnosed: %#v", result.Candidates)
			}
		})
	}
}

func TestGlobalConstantArrayDimensions(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM CONST USER_SIZE,2=3,4\n#DIM USER_ARRAY,USER_SIZE:0\n#DIM USER_FAIL,USER_SIZE:0-3\n"})
	var found bool
	for _, g := range result.Globals {
		if g.Name == "USER_ARRAY" && len(g.Dimensions) == 1 && g.Dimensions[0] == 3 {
			found = true
		}
	}
	if !found || !hasInitialValueCandidate(result, "ERA151", 3) {
		t.Fatalf("globals = %#v; candidates = %#v", result.Globals, result.Candidates)
	}
}

func TestUnknownGlobalDoesNotPoisonIndependentDeclarations(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIMS USER_S=TOSTR(5,\"F0\")\n#DIM CONST USER_SIZE=3\n#DIM USER_A,USER_SIZE\n#DIM USER_B,USER_SIZE-3\n"})
	var found bool
	for _, g := range result.Globals {
		if g.Name == "USER_A" && len(g.Dimensions) == 1 && g.Dimensions[0] == 3 {
			found = true
		}
	}
	if !found || !hasInitialValueCandidate(result, "ERA151", 4) {
		t.Fatalf("globals = %#v; candidates = %#v", result.Globals, result.Candidates)
	}
}

func TestMutableArithmeticDoesNotClaimAnUnexecutedDivision(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n#DIM USER_A=USER_X/0\n#DIM USER_B=USER_X+1/0\n", "main.erb": "@MAIN\n#LOCALSIZE USER_X/0\n#LOCALSIZE 1/0\nRETURN\n"})
	for _, c := range result.Candidates {
		if (c.At.Line == 2 && (c.Code == "ERA170" || c.Code == "ERA151")) && strings.Contains(c.Message, "division or remainder by zero") {
			t.Errorf("non-foldable operator reported an executed fault: %#v", c)
		}
	}
	var saw bool
	for _, c := range result.Candidates {
		if c.At.Line == 3 && strings.Contains(c.Message, "division or remainder by zero") {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("folded division fault missing: %#v", result.Candidates)
	}
}

func TestConditionalPrivateInitializerWidensReachedMutation(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X=0\n",
		"main.erb":   "@MUT\n[IF_FEATURE]\n#DIM USER_PRIVATE=GETNUM(ITEMPRICE,\"\",++USER_X)\n[ENDIF]\nRETURN\n@F(ARG=GETNUM(ITEMPRICE,\"KEY\",1/USER_X))\n#FUNCTION\nRETURNF ARG\n",
	})
	for _, c := range result.Candidates {
		if c.Code == "ERA176" && c.At.Line == 6 && strings.Contains(c.Message, "division or remainder by zero") {
			t.Fatalf("possible mutation remained exact: %#v", result.Candidates)
		}
	}
}
