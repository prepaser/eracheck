package integration

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestJoinedConditionUsesNestedCertifiedFormalFunctionDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@G(ARG)\n#FUNCTION\nRETURNF ARG\n@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE\nVALUE = 1\nIF F(G(VALUE)) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 10
	}) {
		t.Fatalf("nested formal return dependency was not certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionRejectsNestedImpureFormalFunctionDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@G(ARG)\n#FUNCTION\nRETURNF ARG + RAND:2\n@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE\nVALUE = 1\nIF F(G(VALUE)) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 10
	}) {
		t.Fatalf("impure nested formal dependency was certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionRejectsUnknownNestedFormalFunctionDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE\nVALUE = 1\nIF F(G(VALUE)) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
		return d.Code == "ERA200" && d.Line == 7
	}) {
		t.Fatalf("unknown nested formal dependency was certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionUsesCertifiedLiteralFunctionDependency(t *testing.T) {
	for _, test := range []struct {
		result string
		want   bool
	}{{"0", true}, {"RAND:2", false}} {
		dir := t.TempDir()
		source := "@F\n#FUNCTION\nRETURNF " + test.result + "\n@MAIN\n#DIM VALUE\nIF ARG\nVALUE = 1\nELSE\nVALUE = 1\nENDIF\nIF VALUE + F() == 2\nPRINTL maybe\nENDIF\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := era200Lines(result)[11]; got != test.want {
			t.Fatalf("return %s: got %v, want %v: %+v", test.result, got, test.want, result.Diagnostics)
		}
	}
}

func TestJoinedConditionWithholdsUnboundFormalFunctionDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE\nIF RAND:2\nVALUE = 1\nELSE\nVALUE = 2\nENDIF\nIF F(VALUE) == 1\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := era200Lines(result)[12]; got {
		t.Fatalf("formal return dependency was accepted without call-site binding: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionUsesBoundFormalFunctionDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM VALUE\nIF RAND:2\nVALUE = 1\nELSE\nVALUE = 1\nENDIF\nIF F(VALUE) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := era200Lines(result)[11]; !got {
		t.Fatalf("bound formal return dependency was not certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionUsesExactStateBackedArrayIndexDependency(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM TABLE,2\n#DIM USER_I\nUSER_I = 0\nTABLE:0 = 1\nIF F(TABLE:USER_I) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !summaryHasProvenFalseCondition(result, 9) {
		t.Fatalf("exact state-backed index dependency was not certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionRejectsUnknownStateBackedArrayIndex(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM TABLE,2\n#DIM USER_I\nUSER_I = RAND:2\nTABLE:0 = 1\nIF F(TABLE:USER_I) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if got := era200Lines(result)[9]; got {
		t.Fatalf("unknown state-backed index was certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionUsesMixedExactArrayIndexDependencies(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM TABLE,2,2\n#DIM USER_I\nUSER_I = 0\nTABLE:0:1 = 1\nIF F(TABLE:USER_I:1) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !summaryHasProvenFalseCondition(result, 9) {
		t.Fatalf("mixed exact index dependency was not certified: %+v", result.Diagnostics)
	}
}

func TestJoinedConditionRejectsMixedUnknownArrayIndex(t *testing.T) {
	dir := t.TempDir()
	source := "@F(ARG)\n#FUNCTION\nRETURNF ARG\n@MAIN\n#DIM TABLE,2,2\n#DIM USER_I\nUSER_I = RAND:2\nTABLE:0:1 = 1\nIF F(TABLE:USER_I:1) != 1\nPRINTL impossible\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if got := era200Lines(result)[9]; got {
		t.Fatalf("mixed unknown index dependency was certified: %+v", result.Diagnostics)
	}
}
