package analyzer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestStageTimingPreservesResult(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_TABLE,3\n#DIM USER_GRID,2,3\nUSER_TABLE:2=7\nIF F(USER_TABLE,2) != 7\nPRINTL observed\nENDIF\nUSER_GRID:0:1=7\nIF READ_GRID(USER_GRID) == 7\nPRINTL observed\nENDIF\nIF PICK_VALUE(0) == 1\nPRINTL observed\nENDIF\nTRYCALL RESET\nIF CHARANUM != 1\nPRINTL observed\nENDIF\nRETURN\n@F(USER_REF,ARG)\n#FUNCTION\n#DIM REF USER_REF,0\nRETURNF USER_REF:ARG\n@READ_GRID(USER_REF)\n#FUNCTION\n#DIM REF USER_REF,0,0\nRETURNF USER_REF:0:1\n@PICK_VALUE(ARG)\n#FUNCTION\nIF ARG == 0\nRETURNF ARG + 1\nELSE\nRETURNF ARG + 2\nENDIF\n@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	options := []string{"minimal", "full"}
	for _, level := range options {
		want, err := AnalyzeWithOptions(root, Options{AnalysisLevel: level, Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		if level == "full" && want.Errors != 0 {
			t.Fatalf("invalid stage timing fixture: %+v", want.Diagnostics)
		}
		encoded, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		got, entries, err := analyzeWithStageTimings(root, Options{AnalysisLevel: level, Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotJSON, encoded) {
			t.Fatalf("%s timed result differs:\n got %s\nwant %s", level, gotJSON, encoded)
		}
		if len(entries) == 0 {
			t.Fatalf("%s timed analysis recorded no phases", level)
		}
	}

	tinyRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(tinyRoot, "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tinyWant, err := AnalyzeWithOptions(tinyRoot, Options{AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	tinyWantJSON, err := json.Marshal(tinyWant)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, phases, analyzeErr := analyzeWithStageTimings(tinyRoot, Options{AnalysisLevel: "full", Proofs: true})
			if analyzeErr != nil {
				t.Errorf("concurrent timed analysis: %v", analyzeErr)
				return
			}
			encoded, marshalErr := json.Marshal(result)
			if marshalErr != nil || !bytes.Equal(encoded, tinyWantJSON) {
				t.Errorf("concurrent timed result differs: marshal=%v", marshalErr)
			}
			if len(phases) == 0 {
				t.Error("concurrent timed analysis recorded no phases")
			}
		}()
	}
	wg.Wait()
}
