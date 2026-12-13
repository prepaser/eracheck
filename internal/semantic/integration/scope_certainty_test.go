package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestConditionalLocalDoesNotCertifyArgumentType(t *testing.T) {
	root := t.TempDir()
	source := "@F(ARG)\nRETURN\n@MAIN\n[IF_FEATURE]\n#DIMS TEXT\n[ENDIF]\nCALL F(TEXT)\n@AFTER\n#DIMS TEXT\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA154" || candidate.Code == "ERA172" {
			t.Fatalf("uncertain conditional declaration was type checked: %#v", result.Candidates)
		}
	}
}

func TestRejectedConditionalDeclarationKeepsReadonlyBuiltin(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n[IF_FEATURE]\n#DIM RAND\n[ENDIF]\nSETVAR \"RAND\", 1\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		defines  map[string]bool
		readonly bool
	}{{nil, true}, {map[string]bool{"FEATURE": true}, true}, {map[string]bool{"OTHER": true}, true}} {
		loaded, err := frontend.Analyze(frontend.Request{Root: root, Defines: test.defines, Engine: "emuera-em"})
		if err != nil {
			t.Fatal(err)
		}
		readonly := false
		for _, candidate := range semantic.Analyze(loaded.Project, model.Config{Defines: test.defines, Engine: "emuera-em"}).Candidates {
			if candidate.Code == "ERA178" {
				t.Fatalf("conditional named variable was treated as definite: %#v", candidate)
			}
			readonly = readonly || candidate.Code == "ERA216"
		}
		if readonly != test.readonly {
			t.Fatalf("defines=%v: readonly diagnostic = %v, want %v", test.defines, readonly, test.readonly)
		}
	}
}

func TestConditionalNamedVariableDoesNotCertifyValueType(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n[IF_FEATURE]\n#DIM VALUE\n[ENDIF]\nGETVARS \"VALUE\"\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("conditional named variable was treated as a definite type: %#v", candidate)
		}
	}
}

func TestConditionalFactsKeepFunctionOwnersSeparate(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.erb"), []byte("@F\n#DIM X\n[IF_FEATURE]\n#DIMS X\n@OPTIONAL\n#DIMS X\n[ENDIF]\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.erb"), []byte("@G\nRESULT = SETVAR(\"X@F\", \"text\")\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates {
		if candidate.Code == "ERA178" && candidate.At.File == "b.erb" {
			t.Fatalf("conditional fact from another function was lost: %#v", candidate)
		}
	}
}

func TestConditionalRefRankDoesNotCertifyUnknownRank(t *testing.T) {
	root := t.TempDir()
	source := "@TARGET(OUT)\n[IF_FEATURE]\n#DIM REF OUT, 2, 2\n[ENDIF]\nRETURN\n@MAIN\n#DIM VALUE, 2\nCALL TARGET, VALUE\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			t.Fatalf("conditional REF rank was treated as definite: %#v", result.Candidates)
		}
	}
}

func TestConditionalDeclarationDoesNotLeakFactsAfterBranch(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n[IF_FEATURE]\n#DIM CONST VALUE = 1\n#DIMS TEXT\n[ENDIF]\nVALUE = 2\nTEXT = 1\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA134" || candidate.Code == "ERA148" {
			t.Fatalf("uncertain conditional declaration leaked outside its branch: %#v", result.Candidates)
		}
	}
}

func TestConditionalParameterRetypeDoesNotRemainDefinite(t *testing.T) {
	root := t.TempDir()
	source := "@TARGET(USER_PARAM)\n#DIM USER_PARAM\n[IF_FEATURE]\n#DIMS USER_PARAM\n[ENDIF]\nRETURN\n@MAIN\nCALL TARGET, \"text\"\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA154" || candidate.Code == "ERA172" {
			t.Fatalf("conditional parameter retype remained definite: %#v", result.Candidates)
		}
	}
}

func TestConditionalFunctionHeaderDoesNotOwnFollowingSource(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n[IF_FEATURE]\n@OPTIONAL\n[ENDIF]\nVALUE = 1\n@NEXT\n#DIM VALUE\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA037" || candidate.Code == "ERA130" || candidate.Code == "ERA134" {
			t.Fatalf("following source inherited conditional function owner: %#v", result.Candidates)
		}
	}
}

func TestConditionalLocalSizeDoesNotCertifyLocalBounds(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n[IF_FEATURE]\n#LOCALSIZE 2\n[ENDIF]\nPRINTV LOCAL:1\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA138" || candidate.Code == "ERA156" {
			t.Fatalf("conditional local size remained definite: %#v", result.Candidates)
		}
	}
}

func TestUnknownFunctionNamePolicyKeepsExactCallResolution(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL Target, 1\n@Target(ARG)\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Project = loaded.Project.WithLoaderFacts(model.LoaderFacts{Runtime: model.RuntimeSettings{
		Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriUnknown,
	}})
	result := semantic.Analyze(loaded.Project, model.Config{})
	if len(result.Calls) != 1 || result.Calls[0].Target != "Target" || !result.Calls[0].TargetDefined || !result.Calls[0].TargetDefinite || result.Calls[0].TargetAmbiguous {
		t.Fatalf("exactly spelled target was not resolved: %#v", result.Calls)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			t.Fatalf("exactly spelled call was not resolved with unknown function policy: %#v", result.Candidates)
		}
	}
}

func TestUnknownFunctionNamePolicyDoesNotFoldCalls(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL target, 1\n@Target(ARG)\n#DIM ARG\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Project = loaded.Project.WithLoaderFacts(model.LoaderFacts{Runtime: model.RuntimeSettings{
		Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriUnknown,
	}})
	result := semantic.Analyze(loaded.Project, model.Config{World: "closed"})
	if len(result.Calls) != 1 || result.Calls[0].TargetDefined {
		t.Fatalf("case-folded call was resolved with unknown function policy: %#v", result.Calls)
	}
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA172" {
			t.Fatalf("unknown function policy produced a call diagnostic: %#v", result.Candidates)
		}
	}
}

func TestUnknownFunctionNamePolicyRejectsCaseCollision(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL Target, 1\n@Target(ARG)\n#DIM ARG\nRETURN\n@target(ARG)\n#DIM ARG\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Project = loaded.Project.WithLoaderFacts(model.LoaderFacts{Runtime: model.RuntimeSettings{
		Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriUnknown,
	}})
	result := semantic.Analyze(loaded.Project, model.Config{})
	if len(result.Calls) != 1 || result.Calls[0].TargetDefined {
		t.Fatalf("case collision was resolved under unknown function policy: %#v", result.Calls)
	}
}

func TestCompoundCallArgumentKeepsCallScope(t *testing.T) {
	for _, test := range []struct {
		name, declaration, argument string
		warn                        bool
	}{
		{"unknown", "", "TEXT + TEXT", false},
		{"numeric", "#DIM TEXT\n", "TEXT + TEXT", false},
		{"string", "#DIMS TEXT\n", "TEXT + TEXT", true},
		{"forward-method", "", "LATER(TEXT)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@F(ARG)\nRETURN\n@MAIN(TEXT)\n" + test.declaration + "CALL F(" + test.argument + ")\n@LATER(ARG)\n#FUNCTIONS\nRETURNF \"text\"\n@LAST\n#DIMS TEXT\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{})
			found := false
			for _, candidate := range result.Candidates {
				found = found || candidate.Code == "ERA154"
			}
			if found != test.warn {
				t.Fatalf("compound argument lost its call scope: %#v", result.Candidates)
			}
		})
	}
}

func TestConditionalExpressionFunctionDoesNotCertifyType(t *testing.T) {
	for _, define := range []string{"", "FEATURE"} {
		t.Run(define, func(t *testing.T) {
			root := t.TempDir()
			source := "[IF_FEATURE]\n@OPTIONAL(ARG)\n#FUNCTIONS\nRETURNF \"text\"\n[ENDIF]\n@MAIN\nCALL TARGET(OPTIONAL(0))\n@TARGET(ARG)\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			request := frontend.Request{Root: root}
			if define != "" {
				request.Defines = map[string]bool{define: true}
			}
			loaded, err := frontend.Analyze(request)
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{})
			found := false
			for _, candidate := range result.Candidates {
				found = found || candidate.Code == "ERA154"
			}
			if found != (define != "") {
				t.Fatalf("conditional function certainty was ignored: %#v", result.Candidates)
			}
		})
	}
}

func TestEventFunctionLabelsAreScopedPerDefinition(t *testing.T) {
	root := t.TempDir()
	source := "@EVENTFIRST\n$ONLY_FIRST\nRETURN\n@EVENTFIRST\nGOTO ONLY_FIRST\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := semantic.Analyze(loaded.Project, model.Config{})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA101" {
			return
		}
	}
	t.Fatalf("second event definition resolved the first definition's label: %#v", result.Candidates)
}

func TestUncertainCallContractsRemainUnknown(t *testing.T) {
	for _, source := range []string{
		"@TARGET(OUT)\n#DIMS REF OUT\nRETURN\n@CALLER(VALUE)\nCALL TARGET, VALUE\n",
		"[IF_FEATURE]\n@OPTIONAL(A)\nRETURN\n[ENDIF]\n@MAIN\nCALL OPTIONAL(1, 2)\n",
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := frontend.Analyze(frontend.Request{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		result := semantic.Analyze(loaded.Project, model.Config{})
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA139" || candidate.Code == "ERA172" {
				t.Fatalf("uncertain call was type checked: %#v", result.Candidates)
			}
		}
	}
}
