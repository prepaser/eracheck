package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeConditionalFormUsesConstantSelectedBranch(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nVALUE = 1\n" +
		`PRINTFORM \@1?{ABS(1)}#{ABS(2)}\@` + "\n" +
		"IF VALUE != 1\nPRINTL dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[5] {
		t.Fatalf("FORM preservation was not certified: %#v", result.Diagnostics)
	}
}

func TestSelectedFormDoesNotHideSurroundingCalls(t *testing.T) {
	for _, form := range []string{
		`{OPAQUE()}\@1?literal#{ABS(2)}\@`,
		`\@1?literal#{ABS(2)}\@{OPAQUE()}`,
		`\@0?{ABS(2)}#{OPAQUE()}\@`,
		`\@1?literal#{ABS(}\@`,
		strings.Repeat(`\@1?`, 40) + `{OPAQUE()}` + strings.Repeat(`#literal\@`, 40),
	} {
		dir := t.TempDir()
		source := "@MAIN\n#DIM VALUE\nVALUE = 1\nPRINTFORM " + form + "\nIF VALUE != 1\nPRINTL branch\nENDIF\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if era200Lines(result)[5] {
			t.Fatalf("unverified FORM source preserved VALUE: %s: %+v", form, result.Diagnostics)
		}
	}
}

func TestAnalyzeConditionalFormRejectsUnknownBranchEffect(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nVALUE = 1\n" +
		`PRINTFORM \@VALUE?literal#{SETVAR("VALUE", 2)}\@` + "\n" +
		"IF VALUE != 1\nPRINTL dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if era200Lines(result)[5] {
		t.Fatalf("unknown FORM branch was certified: %#v", result.Diagnostics)
	}
}

func TestAnalyzeConditionalFormIgnoresInactiveMutation(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nVALUE = 1\n" +
		`PRINTFORM \@1?literal#{SETVAR("VALUE", 2)}\@` + "\n" +
		"IF VALUE != 1\nPRINTL dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[5] {
		t.Fatalf("inactive FORM mutation was not ignored: %#v", result.Diagnostics)
	}
}

func TestAnalyzeConditionalFormKeepsEffectsAroundSelectedBranch(t *testing.T) {
	dir := t.TempDir()
	source := "@MAIN\n#DIM VALUE\nVALUE = 1\n" +
		`PRINTFORM {ABS(1)} \@1?literal#{SETVAR("VALUE", 2)}\@ {ABS(2)}` + "\n" +
		"IF VALUE != 1\nPRINTL dead\nENDIF\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[5] {
		t.Fatalf("effects around selected FORM branch changed the fact: %#v", result.Diagnostics)
	}
}
