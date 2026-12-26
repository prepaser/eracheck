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

func analyzeInitialValueFiles(t *testing.T, files map[string]string) model.SemanticResult {
	return analyzeInitialValueFilesForEngine(t, files, "emuera-em")
}

func analyzeInitialValueFilesForEngine(t *testing.T, files map[string]string, engine string) model.SemanticResult {
	return analyzeInitialValueFilesWithSourceCheck(t, files, engine, false)
}

func analyzeCleanInitialValueFiles(t *testing.T, files map[string]string) model.SemanticResult {
	return analyzeInitialValueFilesWithSourceCheck(t, files, "emuera-em", true)
}

func requireCleanSource(t *testing.T, loaded frontend.Result) {
	t.Helper()
	structural := frontend.CheckStructure(loaded.Project, false)
	if len(loaded.Candidates) != 0 || len(structural) != 0 {
		t.Fatalf("unexpected source diagnostics: %#v; structure: %#v", loaded.Candidates, structural)
	}
}

func analyzeInitialValueFilesWithSourceCheck(t *testing.T, files map[string]string, engine string, clean bool) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: engine, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if clean {
		requireCleanSource(t, loaded)
	}
	return Analyze(loaded.Project, model.Config{Engine: engine, World: "closed"})
}

func hasInitialValueCandidate(result model.SemanticResult, code string, line int) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code && candidate.At.Line == line {
			return true
		}
	}
	return false
}

func TestMetadataInitialValuesFollowLoaderOrder(t *testing.T) {
	for name, initializer := range map[string]string{
		"literal": "1",
		"log":     "LOG(1)",
		"toint":   `TOINT("1")`,
		"strlens": `STRLENS("A")`,
		"power":   "POWER(2, 3)",
		"forward": "USER_CONST",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"global.erh": "#DIM USER_DIM = " + initializer + "\n#DIM CONST USER_CONST = 1\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			}
			result := analyzeCleanInitialValueFiles(t, files)
			if len(result.Candidates) != 0 {
				t.Fatalf("loader-valid initial value rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataInitialArrayIndexAndSystemTarget(t *testing.T) {
	for name, source := range map[string]string{
		"array":   "#DIM USER_DIMS, 2 = 1, 1\n#DIM USER_INDEX = 0\n@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIMS:USER_INDEX))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"tail":    "#DIM USER_DIMS, 1000000 = 1\n@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIMS:999999))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"target":  "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", TARGET))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"runtime": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", GETTIME()))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		"erdname": "@F(ARGS=ERDNAME(ITEMPRICE, \"KEY\", TARGET))\n#FUNCTIONS\nRETURNF ARGS\n@MAIN\nRETURN\n",
		"static":  "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", USER_DIM))\n#DIM STATIC USER_DIM = 1\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"main.erb": source}
			if header := strings.Index(source, "@F"); header > 0 {
				files["global.erh"], files["main.erb"] = source[:header], source[header:]
			}
			result := analyzeCleanInitialValueFiles(t, files)
			if len(result.Candidates) != 0 {
				t.Fatalf("loader-valid metadata dimension rejected: %#v", result.Candidates)
			}
			if name == "array" || name == "tail" {
				found := false
				for _, global := range result.Globals {
					found = found || global.Name == "USER_DIMS" && global.Known && len(global.Dimensions) == 1
				}
				if !found {
					t.Fatalf("global array declaration not loaded: %#v", result.Globals)
				}
			}
		})
	}
}

func TestMetadataInitialValuesExposeArithmeticFaults(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_DIM = 0\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", 1 / USER_DIM))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("metadata initial zero was not checked for arithmetic fault: %#v", result.Candidates)
	}
}

func TestMetadataRuntimeDimensionValidatesKnownCallFailures(t *testing.T) {
	for name, dimension := range map[string]string{
		"sqrt": "SQRT(-1)",
		"log":  "LOG(0)",
		"rand": "RAND(0)",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", " + dimension + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if !hasInitialValueCandidate(result, "ERA176", 1) {
				t.Fatalf("invalid metadata dimension call was accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataRuntimeDimensionRejectsInvalidRANDSelectors(t *testing.T) {
	for _, dimension := range []string{"RAND", "RAND:0"} {
		t.Run(dimension, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", " + dimension + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if !hasInitialValueCandidate(result, "ERA176", 1) {
				t.Fatalf("invalid RAND selector was accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataRuntimeDimensionHonorsCompatibleRAND(t *testing.T) {
	for _, dimension := range []string{"RAND", "RAND:0"} {
		t.Run(dimension, func(t *testing.T) {
			result := analyzeInitialValueFiles(t, map[string]string{
				"emuera.config": "Imitate behavior for RAND:YES\n",
				"main.erb":      "@F(ARG=GETNUM(ITEMPRICE, \"KEY\", " + dimension + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasInitialValueCandidate(result, "ERA176", 1) {
				t.Fatalf("compatible RAND selector was rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestRejectsKnownMutableDeclarationInitializer(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_MUT\n",
		"main.erb":   "@MAIN\n#DIM USER_VALUE = USER_MUT\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA170", 2) {
		t.Fatalf("known mutable initializer was accepted: %#v", result.Candidates)
	}
}

func TestLeavesUnknownInitializerOpen(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\n#DIM USER_VALUE = UNKNOWN_EXTENSION\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "open"})
	if hasInitialValueCandidate(result, "ERA170", 2) {
		t.Fatalf("unknown initializer was treated as definitely mutable: %#v", result.Candidates)
	}
}

func TestVARSIZERejectsMissingLiteralName(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@MAIN\n#DIM USER_N\nUSER_N = VARSIZE(\"MISSING_ARRAY\")\nRETURN\n",
	})
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA178" && check.Candidate.At.Line == 3 {
			return
		}
	}
	t.Fatalf("missing literal VARSIZE name was accepted: expressions=%#v candidates=%#v checks=%#v", result.Expressions, result.Candidates, result.RuntimeChecks)
}

func TestVARSIZERejectsMissingLiteralNameInDefault(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@F(ARG=VARSIZE(\"MISSING_ARRAY\"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("missing literal VARSIZE default was accepted: %#v", result.Candidates)
	}
}

func TestVARSIZEAcceptsDeclaredLocalNameInDefault(t *testing.T) {
	result := analyzeInitialValueFiles(t, map[string]string{
		"main.erb": "@F(ARG=VARSIZE(\"USER_ARRAY\"))\n#DIM USER_ARRAY, 3\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasInitialValueCandidate(result, "ERA176", 1) {
		t.Fatalf("declared local VARSIZE name was rejected: candidates=%#v variables=%#v functions=%#v", result.Candidates, result.Variables, result.Functions)
	}
}

func TestOwnedTextKeepsMetadataIgnoredSelector(t *testing.T) {
	files := map[string]string{
		"global.erh": "#DIM USER_A, 2\n",
		"main.erb":   "@MAIN\n#DIM USER_N\n;!;USER_N = GETNUM(USER_A:(SQRT(-1)), \"KEY\")\nRETURN\n",
	}
	result := analyzeInitialValueFiles(t, files)
	if hasInitialValueCandidate(result, "ERA178", 3) {
		t.Fatalf("ignored metadata selector was validated after text normalization: %#v", result.Candidates)
	}
}

func TestDeclarationInitializerRestructuresAllOperands(t *testing.T) {
	for name, initializer := range map[string]string{
		"and":         "0 && USER_MUT",
		"or":          "1 || USER_MUT",
		"conditional": "1 ? 2 # USER_MUT",
	} {
		t.Run(name, func(t *testing.T) {
			for _, constant := range []bool{false, true} {
				modifier := ""
				if constant {
					modifier = "CONST "
				}
				result := analyzeInitialValueFiles(t, map[string]string{
					"global.erh": "#DIM " + modifier + "USER_MUT = 0\n",
					"main.erb":   "@MAIN\n#DIM USER_VALUE = " + initializer + "\nRETURN\n",
				})
				if got := hasInitialValueCandidate(result, "ERA170", 2); got == constant {
					t.Fatalf("constant=%t: ERA170=%t, candidates=%#v", constant, got, result.Candidates)
				}
			}
		})
	}
}

func TestExponentBoundaryDefaultsFollowRuntimeProfile(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeInitialValueFilesWithSourceCheck(t, map[string]string{
				"main.erb": "@F(ARG:0=1p63, ARG:1=4611686018427387904p1)\n#FUNCTION\nRETURNF ARG:0 + ARG:1\n@MAIN\nRETURN\n",
			}, engine, true)
			if len(result.Candidates) != 0 {
				t.Fatalf("runtime-valid exponent boundary was rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestExponentOverflowDefaultIsRejected(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			result := analyzeInitialValueFilesForEngine(t, map[string]string{
				"main.erb": "@F(ARG=1p64)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			}, engine)
			if !hasInitialValueCandidate(result, "ERA176", 1) {
				t.Fatalf("overflowing exponent default was accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestExponentBoundaryMethodArgumentUsesRuntimeValue(t *testing.T) {
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{engine: "emuera-em", want: false},
		{engine: "emuera-1824", want: true},
		{engine: "common", want: false},
	} {
		t.Run(test.engine, func(t *testing.T) {
			result := analyzeInitialValueFilesForEngine(t, map[string]string{
				"main.erb": "@F(ARG=ABS(1p63))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			}, test.engine)
			if got := hasInitialValueCandidate(result, "ERA176", 1); got != test.want {
				t.Fatalf("ERA176=%v, want %v: %#v", got, test.want, result.Candidates)
			}
		})
	}
}
