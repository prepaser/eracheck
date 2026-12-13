package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestLegacyCultureDependentFunctionDefinitionStaysAmbiguous(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@sign(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\nCALL SIGN, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime = model.RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriEnabled,
	}
	result := Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "emuera-1824", World: "closed"})
	var found bool
	for _, function := range result.Functions {
		if function.Name == "sign" {
			found = true
			if function.Definite || !function.Ambiguous {
				t.Fatalf("culture-dependent definition was certified: %#v", function)
			}
		}
	}
	if !found || len(result.Calls) != 1 || !result.Calls[0].TargetAmbiguous {
		t.Fatalf("ambiguous function binding was lost: functions=%#v calls=%#v candidates=%#v", result.Functions, result.Calls, result.Candidates)
	}
}

func TestLegacyStableUppercaseFunctionDefinitionRemainsDefinite(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@SIGN(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\nCALL SIGN, 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime = model.RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriEnabled,
	}
	result := Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "emuera-1824", World: "closed"})
	for _, function := range result.Functions {
		if function.Name == "SIGN" && (!function.Definite || function.Ambiguous) {
			t.Fatalf("stable uppercase definition became uncertain: %#v", function)
		}
	}
	if len(result.Calls) != 1 || !result.Calls[0].TargetDefined || result.Calls[0].TargetAmbiguous {
		t.Fatalf("stable uppercase call was not resolved: %#v", result.Calls)
	}
}

func TestLegacyStableUppercaseBuiltinRemainsCallable(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\n#DIM N\nN = SIGN(1)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime = model.RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriEnabled,
	}
	result := Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "emuera-1824", World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA148" || candidate.Code == "ERA154" || candidate.Code == "ERA177" {
			t.Fatalf("stable builtin received a false diagnostic: %#v", candidate)
		}
	}
}

func TestLegacyCultureAmbiguousDuplicateNamesStayUnknown(t *testing.T) {
	labels := analyzeLegacyDefinitionSource(t, "@MAIN\n$I\nRETURN\n$i\nRETURN\n")
	for _, candidate := range labels.Candidates {
		if candidate.Code == "ERA012" {
			t.Fatalf("culture-dependent labels were treated as duplicates: %#v", labels.Candidates)
		}
	}

	exactLabels := analyzeLegacyDefinitionSource(t, "@MAIN\n$I\nRETURN\n$I\nRETURN\n")
	if !hasSemanticCandidate(exactLabels, "ERA012") {
		t.Fatalf("identical labels lost duplicate diagnostic: %#v", exactLabels.Candidates)
	}

	legacyGlobals := analyzeFormalBindingFiles(t, map[string]string{
		"globals.erh": "#DIM USER_I\n",
		"main.erb":    "@MAIN\n#DIM USER_i\nRETURN\n",
	}, "emuera-1824")
	if hasSemanticCandidate(legacyGlobals, "ERA170") {
		t.Fatalf("culture-dependent private/global collision was certified: %#v", legacyGlobals.Candidates)
	}

	exactGlobals := analyzeFormalBindingFiles(t, map[string]string{
		"globals.erh": "#DIM USER_i\n",
		"main.erb":    "@MAIN\n#DIM USER_i\nRETURN\n",
	}, "emuera-1824")
	if !hasSemanticCandidate(exactGlobals, "ERA170") {
		t.Fatalf("identical private/global names lost collision diagnostic: %#v", exactGlobals.Candidates)
	}

	modernGlobals := analyzeFormalBindingFiles(t, map[string]string{
		"globals.erh": "#DIM USER_I\n",
		"main.erb":    "@MAIN\n#DIM USER_i\nRETURN\n",
	}, "emuera-em")
	if !hasSemanticCandidate(modernGlobals, "ERA170") {
		t.Fatalf("modern ordinal variable folding lost collision diagnostic: %#v", modernGlobals.Candidates)
	}

	legacyLocals := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": "@MAIN\n#DIM USER_I\n#DIM USER_i\nRETURN\n",
	}, "emuera-1824")
	if hasSemanticCandidate(legacyLocals, "ERA130") {
		t.Fatalf("culture-dependent local declarations were treated as duplicates: %#v", legacyLocals.Candidates)
	}

	exactLocals := analyzeFormalBindingFiles(t, map[string]string{
		"main.erb": "@MAIN\n#DIM USER_i\n#DIM USER_i\nRETURN\n",
	}, "emuera-1824")
	if !hasSemanticCandidate(exactLocals, "ERA130") {
		t.Fatalf("identical local declarations lost duplicate diagnostic: %#v", exactLocals.Candidates)
	}

	for _, engine := range []string{"emuera-1824", "common"} {
		t.Run(engine+" stale string", func(t *testing.T) {
			staleString := analyzeFormalBindingFiles(t, map[string]string{
				"globals.erh": "#DIMS CONST USER_I = \"first\"\n#DIMS CONST USER_i = \"second\"\n#DIM CONST USER_N = USER_i\n",
				"main.erb":    "@MAIN\nRETURN\n",
			}, engine)
			if hasSemanticCandidateAt(staleString, "ERA170", 3) {
				t.Fatalf("ambiguous global string constant was republished: %#v", staleString.Candidates)
			}
		})
	}
}

func hasSemanticCandidate(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}

func hasSemanticCandidateAt(result model.SemanticResult, code string, line int) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code && candidate.At.Line == line {
			return true
		}
	}
	return false
}

func analyzeLegacyDefinitionSource(t *testing.T, source string) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime = model.RuntimeSettings{
		Engine: "emuera-1824", Loaded: true, IgnoreCase: model.TriEnabled,
		CompatiFunctionNoignoreCase: model.TriEnabled,
	}
	return Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "emuera-1824", AnalysisLevel: model.AnalysisLevelFull})
}

func TestLegacyDefinitionOwnersUseVariableCasePolicy(t *testing.T) {
	t.Run("system title", func(t *testing.T) {
		result := analyzeLegacyDefinitionSource(t, "@system_title\nADDDEFCHARA\nRETURN\n")
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA156" && candidate.Message == "ADDDEFCHARA is only valid directly inside SYSTEM_TITLE" {
				t.Fatalf("lowercase SYSTEM_TITLE was rejected: %#v", result.Candidates)
			}
		}
		found := false
		for _, effect := range result.RuntimeEffects {
			if effect.Family == model.RuntimeEffectCharacter && effect.Operation == model.RuntimeEffectDefaultCharacter {
				found = true
				if effect.Status != model.RuntimeEffectUnknown {
					t.Fatalf("culture-dependent SYSTEM_TITLE effect was certified or rejected: %#v", result.RuntimeEffects)
				}
			}
		}
		if !found {
			t.Fatalf("missing ADDDEFCHARA effect: %#v", result.RuntimeEffects)
		}
	})

	t.Run("private default", func(t *testing.T) {
		result := analyzeLegacyDefinitionSource(t, "@foo(ARG=INDEX)\n#DIM CONST INDEX=1\nRETURN\n@MAIN\nRETURN\n")
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA176" && candidate.At.Line == 1 {
				t.Fatalf("private constant default was rejected: %#v", result.Candidates)
			}
		}
	})

	t.Run("private extent", func(t *testing.T) {
		result := analyzeLegacyDefinitionSource(t, "@foo(USER_TAB:ONE)\n#DIM CONST ONE=2\n#DIM USER_TAB,2\nRETURN\n@MAIN\nRETURN\n")
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA176" && candidate.At.Line == 1 && contains(candidate.Message, "outside its declared extent")
		}
		if !found {
			t.Fatalf("private extent overflow was not diagnosed: %#v", result.Candidates)
		}
	})
}

func TestUnknownFunctionPolicyKeepsExactDefinitionScope(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@Target(ARG=INDEX)\n#DIM CONST INDEX=1\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime = model.RuntimeSettings{
		Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriUnknown,
	}
	result := Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{World: "closed"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 1 {
			t.Fatalf("exact definition scope was discarded under unknown function policy: %#v", result.Candidates)
		}
	}
}
