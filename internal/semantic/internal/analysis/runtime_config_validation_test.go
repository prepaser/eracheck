package analysis

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestRuntimeSystemNoTargetValidation(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{name: "partial", source: "@MAIN\nPRINTV CFLAG:0\n", want: true},
		{name: "nested partial", source: "@MAIN\nPRINTV TOSTR(CFLAG:0)\n", want: true},
		{name: "explicit", source: "@MAIN\nPRINTV CFLAG:0:0\n", want: false},
		{name: "metadata bare", source: "@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\")\n", want: false},
		{name: "command metadata name", source: "@GETNUM(ARG)\nRETURN\n@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\")\n", want: false},
		{name: "forward command metadata name", source: "@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\")\nRETURN\n@GETNUM(ARG)\nRETURN\n", want: false},
		{name: "forward method metadata name", source: "@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\")\nRETURN\n@GETNUM(ARG,ARGS)\n#FUNCTION\nRETURNF 0\n", want: true},
		{name: "forward command and ordinary character read", source: "@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\") + CFLAG\nRETURN\n@GETNUM(ARG)\nRETURN\n", want: true},
		{name: "array reference bare", source: "@MAIN\nPRINTV SUMCARRAY(CFLAG)\n", want: true},
		{name: "user metadata name", source: "@GETNUM(ARG)\n#FUNCTION\nRETURNF 0\n@MAIN\nPRINTV GETNUM(CFLAG, \"KEY\")\n", want: true},
		{name: "character scalar bare", source: "@MAIN\nPRINTV NAME\n", want: true},
		{name: "character scalar", source: "@MAIN\nPRINTV NAME:0\n", want: false},
		{name: "conditional partial", source: "@MAIN\n[IF_UNKNOWN]\nPRINTV CFLAG:0\n[ENDIF]\n", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeRuntimeConfigFixture(t, test.source, "Do not auto-complete arguments for character variables:YES")
			if got := hasRuntimeConfigCandidate(result, "ERA156"); got != test.want {
				t.Fatalf("ERA156 = %v, want %v: %#v", got, test.want, result.Candidates)
			}
		})
	}
}

func TestUnknownFunctionPolicyKeepsPossibleMetadataReference(t *testing.T) {
	analyzer := projectAnalyzer{
		config: model.Config{Engine: "common"},
		names: symbols.NewPolicy(model.RuntimeSettings{Engine: "common", Loaded: true,
			IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriEnabled}),
	}
	if analyzer.names.FunctionKnown() || !analyzer.runtimeMetadataBuiltin("getnum") {
		t.Fatal("possible builtin metadata reference was treated as a definite value read")
	}
}

func TestRuntimeSystemNoTargetValidatesUserCharacterData(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Do not auto-complete arguments for character variables:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_C, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{name: "partial", source: "@MAIN\nPRINTV USER_C:0\nRETURN\n", want: true},
		{name: "explicit", source: "@MAIN\nPRINTV USER_C:0:0\nRETURN\n", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "closed"})
			if got := hasRuntimeConfigCandidate(result, "ERA156"); got != test.want {
				t.Fatalf("ERA156 = %v, want %v: %#v", got, test.want, result.Candidates)
			}
		})
	}
}

func TestRuntimeSystemNoTargetKeepsConditionalCharacterDataUnknown(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Do not auto-complete arguments for character variables:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("[IF_FEATURE]\n#DIM CHARADATA USER_C, 2\n[ENDIF]\n@MAIN\nPRINTV USER_C:0\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "closed"})
	if hasRuntimeConfigCandidate(result, "ERA156") {
		t.Fatalf("conditional character declaration produced a definite target diagnostic: %#v", result.Candidates)
	}
}

func TestRuntimeScalarShapeValidation(t *testing.T) {
	for _, source := range []string{
		"@MAIN\nPRINTS MONEYLABEL:0\n",
		"@MAIN\nPRINTS MONEYLABEL:0 + \"x\"\n",
		"@MAIN\nPRINTS DRAWLINESTR:0\n",
		"@MAIN\nPRINTV CHARANUM:0\n",
		"@MAIN\nPRINTV __LINE__:0\n",
	} {
		result := analyzeRuntimeConfigFixture(t, source, "")
		if !hasRuntimeConfigCandidate(result, "ERA138") {
			t.Fatalf("missing scalar shape diagnostic for %q: %#v", source, result.Candidates)
		}
	}
	for _, source := range []string{
		"@MAIN\nPRINTS MONEYLABEL\n",
		"@MAIN\nPRINTS NAME:0\n",
		"@MAIN\n#DIM MONEY,2\nPRINTS MONEY:0\n",
	} {
		result := analyzeRuntimeConfigFixture(t, source, "")
		if hasRuntimeConfigCandidate(result, "ERA138") {
			t.Fatalf("unexpected scalar shape diagnostic for %q: %#v", source, result.Candidates)
		}
	}
}

func TestRuntimeFunctionOverrideAndStringAssignmentValidation(t *testing.T) {
	override := analyzeRuntimeConfigFixture(t, "@ABS(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n", "Allow overriding system functions:NO")
	if !hasRuntimeConfigCandidate(override, "ERA156") {
		t.Fatalf("missing builtin override diagnostic: %#v", override.Candidates)
	}
	event := analyzeRuntimeConfigFixture(t, "@EVENTFIRST\nRETURN\n@MAIN\nRETURN\n", "Allow overriding system functions:NO")
	if hasRuntimeConfigCandidate(event, "ERA156") {
		t.Fatalf("event function was treated as a builtin method override: %#v", event.Candidates)
	}
	plain := analyzeRuntimeConfigFixture(t, "@MAIN\n#DIMS USER_S\nUSER_S = 1\n", "String variable assignment on valid with string expression:YES")
	if !hasRuntimeConfigCandidate(plain, "ERA156") {
		t.Fatalf("missing strict string assignment diagnostic: %#v", plain.Candidates)
	}
	explicit := analyzeRuntimeConfigFixture(t, "@MAIN\n#DIMS USER_S\nUSER_S '= 1\n", "String variable assignment on valid with string expression:YES")
	if hasRuntimeConfigCandidate(explicit, "ERA156") {
		t.Fatalf("explicit string expression was rejected: %#v", explicit.Candidates)
	}
	interpolated := analyzeRuntimeConfigFixture(t, "@MAIN\n#DIMS USER_S\nUSER_S = {CFLAG:0}\n", "Do not auto-complete arguments for character variables:YES")
	if !hasRuntimeConfigCandidate(interpolated, "ERA156") {
		t.Fatalf("formatted string interpolation did not validate its character selector: %#v", interpolated.Candidates)
	}
}

func TestFormattedStringAssignmentChecksBuiltinContracts(t *testing.T) {
	result := analyzeRuntimeConfigFixture(t, `@MAIN
#DIMS USER_S
USER_S = {CONVERT("10", "16")}
USER_S = {GETCONFIGS(1)}
`, "")
	var typeErrors int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA178" {
			typeErrors++
		}
	}
	if typeErrors != 3 {
		t.Fatalf("formatted builtin contract diagnostics = %d; candidates = %#v", typeErrors, result.Candidates)
	}

	strict := analyzeRuntimeConfigFixture(t, `@MAIN
#DIMS USER_S
USER_S = {CONVERT("10", "16")}
`, "String variable assignment on valid with string expression:YES")
	for _, candidate := range strict.Candidates {
		if candidate.Code == "ERA178" {
			t.Fatalf("strict string assignment evaluated a rejected formatted RHS: %#v", strict.Candidates)
		}
	}
	if !hasRuntimeConfigCandidate(strict, "ERA156") {
		t.Fatalf("strict string assignment lost ERA156: %#v", strict.Candidates)
	}
}

func analyzeRuntimeConfigFixture(t *testing.T, source, config string) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if config != "" {
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(config+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em", World: "closed"})
	return result
}

func hasRuntimeConfigCandidate(result model.SemanticResult, code string) bool {
	for _, candidate := range result.Candidates {
		if candidate.Code == code {
			return true
		}
	}
	return false
}
