package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/defaults"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func TestAnalyzeChecksCallsInFunctionDefaults(t *testing.T) {
	root := t.TempDir()
	source := "@TARGET1(ARG=VALUE())\n@TARGET2(ARG=MISSING())\n@TARGET3(ARG=RAND(1))\n@TARGET4(ARG=ABS(RAND(1)))\n@TARGET5(ARG=ABS(1))\n@VALUE\n#FUNCTION\nRETURNF 1\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for line := 1; line <= 5; line++ {
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA176" && candidate.At.Line == line
		}
		if found != (line < 5) {
			t.Fatalf("line %d default diagnostic = %v; candidates = %#v", line, found, result.Candidates)
		}
	}
}

func TestMalformedNumericFunctionDefault(t *testing.T) {
	for _, test := range []struct {
		source, world string
		want          bool
	}{{"1 +", "", true}, {"(1 +)", "", true}, {"1 + 2", "", false}, {"-1", "", false}, {"UNKNOWN_VALUE", "open", false}, {"UNKNOWN_VALUE", "closed", true}} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(ARG = "+test.source+")\nRETURN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := frontend.Analyze(frontend.Request{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		result := Analyze(loaded.Project, model.Config{World: test.world})
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA176"
		}
		if found != test.want {
			t.Fatalf("%q (%s): %+v", test.source, test.world, result.Candidates)
		}
	}
}

func TestBuiltinContractsInFunctionDefaults(t *testing.T) {
	for _, test := range []struct {
		name, parameter, value string
		want                   bool
	}{
		{name: "missing", value: "ABS()", want: true},
		{name: "extra", value: "ABS(1, 2)", want: true},
		{name: "wrong type", value: `ABS("x")`, want: true},
		{name: "nested arithmetic fault", parameter: "ARGS", value: "TOSTR(1/0)", want: true},
		{name: "remainder overflow", value: "(-9223372036854775807 - 1) % -1", want: true},
		{name: "nested arithmetic control", parameter: "ARGS", value: "TOSTR(1)", want: false},
		{name: "valid", value: "ABS(1)", want: false},
		{name: "toint unknown unicode", value: `TOINT("日本語")`},
		{name: "toint overflow", value: `TOINT("9223372036854775808")`, want: true},
		{name: "toint missing digits", value: `TOINT("+abc")`},
		{name: "toint sign only", value: `TOINT("-")`},
		{name: "toint sign followed by punctuation", value: `TOINT("-.1")`},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			parameter := test.parameter
			if parameter == "" {
				parameter = "ARG"
			}
			source := "@F(" + parameter + " = " + test.value + ")\nRETURN\n@MAIN\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{})
			found := false
			for _, candidate := range result.Candidates {
				found = found || candidate.Code == "ERA176" && candidate.At.Line == 1
			}
			if found != test.want {
				t.Fatalf("ERA176 = %t, want %t; candidates = %#v", found, test.want, result.Candidates)
			}
		})
	}
}

func TestStringMethodFailuresInFunctionDefaults(t *testing.T) {
	tests := []struct {
		name, parameter, value, reason string
	}{
		{name: "regex", parameter: "ARG", value: `STRCOUNT("x", "[")`, reason: "invalid regular expression literal"},
		{name: "numeric format", parameter: "ARGS", value: `TOSTR(1, "Q")`, reason: "invalid numeric format literal"},
		{name: "formatted expression", parameter: "ARGS", value: `STRFORM("%TOSTR(1+2)%")`, reason: "non-constant formatted string literal"},
		{name: "conditional formatted string", parameter: "ARGS", value: `STRFORM("\\@1?yes#no\\@")`, reason: "non-constant formatted string literal"},
		{name: "malformed form brace", parameter: "ARGS", value: `STRFORM("{")`, reason: "invalid string template literal"},
		{name: "malformed form percent", parameter: "ARGS", value: `STRFORM("%")`, reason: "invalid string template literal"},
		{name: "malformed HTML", parameter: "ARG", value: `HTML_STRINGLEN("<")`, reason: "invalid HTML string literal"},
		{name: "unclosed HTML tag", parameter: "ARG", value: `HTML_STRINGLEN("<b>")`, reason: "invalid HTML string literal"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@F(" + test.parameter + " = " + test.value + ")\nRETURN\n@MAIN\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			requireCleanSource(t, loaded)
			candidates := Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates
			if len(candidates) != 1 || candidates[0].Code != "ERA176" || candidates[0].At.Line != 1 || !strings.Contains(candidates[0].Message, test.reason) {
				t.Fatalf("expected %q for %s: %#v", test.reason, test.value, candidates)
			}
		})
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(ARGS = STRFORM(\"plain\"))\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	requireCleanSource(t, loaded)
	if candidates := Analyze(loaded.Project, model.Config{}).Candidates; len(candidates) != 0 {
		t.Fatalf("constant STRFORM default was rejected: %#v", candidates)
	}
	for _, value := range []string{`STRFORM("plain\n{")`, `STRFORM("plain\n%")`} {
		root := t.TempDir()
		source := "@F(ARGS = " + value + ")\nRETURN\n@MAIN\nRETURN\n"
		if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := frontend.Analyze(frontend.Request{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		requireCleanSource(t, loaded)
		if candidates := Analyze(loaded.Project, model.Config{}).Candidates; len(candidates) != 0 {
			t.Fatalf("newline-terminated constant STRFORM default was rejected: %s: %#v", value, candidates)
		}
	}
}

func TestCommonDefaultsRecognizeRuntimeSpecificFoldableMethods(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F(ARG = GETDOINGFUNCTION())\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{Engine: "common"}).Candidates {
		if candidate.Code == "ERA176" {
			t.Fatalf("runtime-specific foldable method was treated as undefined: %#v", candidate)
		}
	}
}

func TestCustomBuiltinsSuppressUnknownDefaultMethod(t *testing.T) {
	tests := []struct {
		name, engine, builtin string
	}{
		{name: "custom", engine: "emuera-em", builtin: "EXT"},
		{name: "runtime override", engine: "emuera-1824", builtin: "GETDOINGFUNCTION"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@F(ARG = " + test.builtin + "())\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{
				Engine:   test.engine,
				Builtins: map[string]bool{test.builtin: true},
			})
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && candidate.At.Line == 1 {
					t.Fatalf("custom builtin was rejected: %#v", result.Candidates)
				}
			}
		})
	}
}

func TestLightDefaultTypeUsesSelectedRuntime(t *testing.T) {
	for _, value := range []string{"GETDOINGFUNCTION()", "TOSTR(GETDOINGFUNCTION())"} {
		t.Run(value, func(t *testing.T) {
			root := t.TempDir()
			source := "@F(NUM = " + value + ")\n#DIM NUM\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelLight, Engine: "emuera-em"})
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && candidate.At.Line == 1 {
					return
				}
			}
			t.Fatalf("missing ERA176 for %s: %#v", value, result.Candidates)
		})
	}
}

func TestConditionalUserFunctionInDefaultRemainsUnknown(t *testing.T) {
	root := t.TempDir()
	source := "[IF_FEATURE]\n@TOSTR(ARG)\n#FUNCTION\nRETURNF ARG\n[ENDIF]\n@F(ARG = TOSTR(1))\nRETURN\n@MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{}).Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 6 {
			t.Fatalf("conditional user function default was treated as definite: %#v", candidate)
		}
	}
}

func TestLightChecksDefaultTypeAfterParameterDeclaration(t *testing.T) {
	for _, test := range []struct {
		name, declaration, defaultValue string
		want                            bool
	}{
		{name: "wrong type", declaration: "#DIM NUM", defaultValue: `"bad"`, want: true},
		{name: "matching type", declaration: "#DIM NUM", defaultValue: "1"},
		{name: "unknown parameter type", declaration: "", defaultValue: `"bad"`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@F(NUM = " + test.defaultValue + ")\n" + test.declaration + "\nRETURN\n@MAIN\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{AnalysisLevel: model.AnalysisLevelLight})
			found := false
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA176" && candidate.At.Line == 1 {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("ERA176 = %t, want %t; candidates = %#v", found, test.want, result.Candidates)
			}
		})
	}
}

func TestFunctionDefaultsRequireCompiletimeTerms(t *testing.T) {
	for _, test := range []struct {
		name, parameter, value string
		want                   bool
	}{
		{name: "pseudo scalar", value: "CHARANUM", want: true},
		{name: "pseudo array", value: "RAND:1", want: true},
		{name: "last load text pseudo", parameter: "ARGS", value: "LASTLOAD_TEXT", want: true},
		{name: "timeout pseudo", value: "ISTIMEOUT", want: true},
		{name: "mutable array", value: "FLAG:0", want: true},
		{name: "string literal", parameter: "ARGS", value: `"ok"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			parameter := test.parameter
			if parameter == "" {
				parameter = "ARG"
			}
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@F("+parameter+" = "+test.value+")\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			requireCleanSource(t, loaded)
			result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			if test.want {
				if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA176" || result.Candidates[0].At.Line != 1 || !strings.Contains(result.Candidates[0].Message, "not a compile-time term") {
					t.Fatalf("compile-time default diagnostic missing: %#v", result.Candidates)
				}
			} else if len(result.Candidates) != 0 {
				t.Fatalf("valid default rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestFunctionDefaultsValidateItemPriceKeywords(t *testing.T) {
	for _, test := range []struct {
		name, value string
		want        bool
	}{
		{name: "valid", value: `ITEMPRICE:"ONE"`},
		{name: "missing", value: `ITEMPRICE:"MISSING"`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "CSV", "ITEM.csv"), []byte("0,ONE\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, test.name+".erb")
			if err := os.WriteFile(path, []byte("@F(ARG = "+test.value+")\nRETURN\n@MAIN\nRETURN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			requireCleanSource(t, loaded)
			result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			if test.want {
				if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA176" || result.Candidates[0].At.Line != 1 || !strings.Contains(result.Candidates[0].Message, "not a compile-time term") {
					t.Fatalf("missing keyword diagnostic: %#v", result.Candidates)
				}
			} else if len(result.Candidates) != 0 {
				t.Fatalf("valid keyword rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestFunctionDefaultsAcceptConstantArrayElement(t *testing.T) {
	root := t.TempDir()
	source := "@F(ARG = USER_C:0)\n#DIM CONST USER_C, 2 = 1, 2\nRETURN\n@MAIN\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	requireCleanSource(t, loaded)
	if candidates := Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates; len(candidates) != 0 {
		t.Fatalf("constant array default rejected: %#v", candidates)
	}
}

func TestFunctionDefaultsCheckBuiltinReferenceArguments(t *testing.T) {
	source := "@JOIN(ARGS = STRJOIN(1))\nRETURN\n" +
		"@NAME(ARGS = ERDNAME(0, 1))\nRETURN\n" +
		"@FIND(ARG = FINDELEMENT(1, 2))\nRETURN\n" +
		"@NUM(ARG = GETNUM(1, \"KEY\"))\nRETURN\n@MAIN\nRETURN\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, line := range []int{1, 3, 5, 7} {
		found := false
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA176" && candidate.At.Line == line {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing ERA176 at line %d: %#v", line, result.Candidates)
		}
	}
}

func TestFunctionDefaultsAcceptFoldableArrayReferences(t *testing.T) {
	source := "@F(ARGS = STRJOIN(F_VALUES))\n#DIMS CONST F_VALUES, 2 = \"a\", \"b\"\nRETURN\n" +
		"@G(ARG = FINDELEMENT(G_VALUES, 1))\n#DIM CONST G_VALUES, 2 = 1, 2\nRETURN\n" +
		"@H(ARG = FINDLASTELEMENT(H_VALUES, 1))\n#DIM CONST H_VALUES, 2 = 1, 2\nRETURN\n" +
		"@I(ARG = GETNUM(I_TABLE, \"KEY\"))\n#DIMS I_TABLE\nRETURN\n" +
		"@J(ARGS = ERDNAME(J_TABLE, 0))\n#DIMS J_TABLE\nRETURN\n" +
		"@MAIN\nRETURN\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates {
		if candidate.Code == "ERA176" && (candidate.At.Line == 1 || candidate.At.Line == 4 || candidate.At.Line == 7 || candidate.At.Line == 10 || candidate.At.Line == 13) {
			t.Fatalf("foldable reference default rejected: %#v", candidate)
		}
	}
}

func TestFunctionDefaultsUseTheHeaderFunctionScope(t *testing.T) {
	source := "@F(ARGS = STRJOIN(F_VALUES))\n#DIMS CONST F_VALUES, 2 = \"a\", \"b\"\nRETURN\n" +
		"@G(ARGS = STRJOIN(G_VALUES))\n#DIMS G_VALUES, 2\nRETURN\n@MAIN\nRETURN\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 1 {
			t.Fatalf("constant array default rejected: %#v", candidate)
		}
	}
	found := false
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" && candidate.At.Line == 4 {
			found = true
		}
	}
	if !found {
		t.Fatalf("mutable array default was accepted: %#v", result.Candidates)
	}
}

func TestDefaultExpressionSourcePreservesGrouping(t *testing.T) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, "VALUES:(2*(2+3))")
	if !ok {
		t.Fatal("failed to parse source expression")
	}
	serialized := defaults.ExpressionSource(&store, id)
	copy := model.NewExprStore()
	copyID, ok := model.ParseExpression(&copy, serialized)
	if !ok {
		t.Fatalf("serialized expression did not parse: %q", serialized)
	}
	for _, input := range []struct {
		store *model.ExprStore
		id    model.ExprID
	}{{&store, id}, {&copy, copyID}} {
		node, ok := input.store.Node(input.id)
		if !ok || node.Kind != model.ExprArray || input.store.Symbol(node.Symbol()) != "VALUES" || len(input.store.Args(node)) != 1 {
			t.Fatalf("array expression lost during serialization: %q", serialized)
		}
		value := expr.EvaluateID(input.store, input.store.Args(node)[0], nil, nil, nil)
		if !value.Known || value.Value != 10 {
			t.Fatalf("index expression value = %#v, want 10: %q", value, serialized)
		}
	}
}

func TestFunctionDefaultsUseNativeConstantAndMetadataArrayRules(t *testing.T) {
	tests := []struct {
		name, source string
		wantError    bool
	}{
		{
			name:   "implicit constant array element",
			source: "@F(ARGS = STRJOIN(USER_S))\n#DIMS CONST USER_S = \"ok\"\nRETURN\n",
		},
		{
			name:   "metadata selector is not evaluated",
			source: "@F(ARG = GETNUM(USER_T:USER_I, \"KEY\"))\n#DIMS USER_T\n#DIM USER_I\nRETURN\n",
		},
		{
			name:   "nested metadata selector is not evaluated",
			source: "@F(ARG = ABS(GETNUM(USER_T:(1/0), \"KEY\")))\n#DIMS USER_T\nRETURN\n",
		},
		{
			name:   "metadata negative selector",
			source: "@F(ARG = GETNUM(ITEMPRICE:-1, \"KEY\"))\nRETURN\n",
		},
		{
			name:   "metadata scalar system variable",
			source: "@F(ARG = GETNUM(GAMEBASE_GAMECODE, \"KEY\"))\nRETURN\n",
		},
		{
			name:   "metadata character array explicit selector",
			source: "@F(ARG = GETNUM(CFLAG:0:0, \"KEY\"))\nRETURN\n",
		},
		{
			name:   "metadata character scalar selector",
			source: "@F(ARG = GETNUM(NAME:0, \"KEY\"))\nRETURN\n",
		},
		{
			name:      "metadata partial multidimensional selector",
			source:    "@F(ARG = GETNUM(USER_T:0, \"KEY\"))\n#DIM USER_T, 2, 2\nRETURN\n",
			wantError: true,
		},
		{
			name:      "metadata selector rank",
			source:    "@F(ARG = GETNUM(USER_T:0:0, \"KEY\"))\n#DIMS USER_T\nRETURN\n",
			wantError: true,
		},
		{
			name:      "constant array negative index",
			source:    "@F(ARG = USER_C:-1)\n#DIM CONST USER_C, 2 = 1, 2\nRETURN\n",
			wantError: true,
		},
		{
			name:      "constant array excess rank",
			source:    "@F(ARG = USER_C:0:0)\n#DIM CONST USER_C, 2 = 1, 2\nRETURN\n",
			wantError: true,
		},
		{
			name:      "constant subname bounds",
			source:    "@F[USER_C:2]\n#DIM CONST USER_C, 2 = 1, 2\nRETURN\n",
			wantError: true,
		},
		{
			name:      "constant subname nested bounds",
			source:    "@F[1 + USER_C:2]\n#DIM CONST USER_C, 2 = 1, 2\nRETURN\n",
			wantError: true,
		},
		{
			name:      "metadata selector in subname is rejected",
			source:    "@F[GETNUM(ITEMPRICE:-1, \"KEY\")]\nRETURN\n",
			wantError: true,
		},
		{
			name:      "metadata subname rank",
			source:    "@F[GETNUM(USER_T:0:0, \"KEY\")]\n#DIMS USER_T\nRETURN\n",
			wantError: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, candidate := range Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates {
				found = found || candidate.Code == "ERA176" && candidate.At.Line == 1
			}
			if found != test.wantError {
				t.Fatalf("ERA176 = %t, want %t", found, test.wantError)
			}
		})
	}
}

func TestFunctionSubnamesRejectListsWithStringArrayIndices(t *testing.T) {
	tests := []struct {
		name, source string
		wantError    bool
	}{
		{
			name:      "known CSV keyword",
			source:    "@F[ITEMPRICE:\"ONE\"]\nRETURN\n",
			wantError: true,
		},
		{
			name:      "missing CSV keyword",
			source:    "@F[ITEMPRICE:\"MISSING\"]\nRETURN\n",
			wantError: true,
		},
		{
			name:      "metadata selector string is rejected",
			source:    "@F[GETNUM(ITEMPRICE:\"MISSING\", \"KEY\")]\nRETURN\n",
			wantError: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "CSV"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "CSV", "ITEM.csv"), []byte("0,ONE\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, test.name+".erb")
			if err := os.WriteFile(path, []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, candidate := range Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates {
				found = found || candidate.Code == "ERA176" && candidate.At.Line == 1
			}
			if found != test.wantError {
				t.Fatalf("ERA176 = %t, want %t; candidates=%#v", found, test.wantError, Analyze(loaded.Project, model.Config{Engine: "emuera-em"}).Candidates)
			}
		})
	}
}
