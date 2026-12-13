package integration

import (
	"path/filepath"
	"testing"
)

func TestRuntimeSelectorBindingUsesExactNodeLineage(t *testing.T) {
	for _, body := range []string{"TARGET = 0\nCFLAG:TARGET:0 = 2\nIF CFLAG:0:0 != 2", "TARGET = 0\nCFLAG:0:0 = 2\nIF CFLAG:TARGET:0 != 2"} {
		dir := t.TempDir()
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n"+body+"\nPRINTL branch\nENDIF\n"), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !era200Lines(result)[4] {
			t.Fatalf("binding failed: %s: %+v", body, result.Diagnostics)
		}
	}
}

func TestUnknownSelectorConditionsRemainSilent(t *testing.T) {
	for _, selector := range []string{"TARGET = RAND:2", "IF ARG\nTARGET = 0\nENDIF", "TARGET = 0\nTARGET = 1"} {
		dir := t.TempDir()
		source := "@MAIN(ARG)\nCFLAG:0:0 = 2\n" + selector + "\nIF CFLAG:TARGET:0 != 2\nPRINTL branch\nENDIF\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA200" {
				t.Fatalf("unknown selector: %s: %+v", selector, result.Diagnostics)
			}
		}
	}
}
