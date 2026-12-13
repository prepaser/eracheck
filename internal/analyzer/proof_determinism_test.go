package analyzer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestProofResultIsDeterministic(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_A\n#DIM USER_B\nUSER_A = ZERO(1)\nUSER_B = ZERO(2)\nIF USER_A == 0 && USER_B == 0\nPRINTL live\nENDIF\n@ZERO(ARG)\n#FUNCTION\nRETURNF 0\n"
	if err := os.WriteFile(filepath.Join(root, "MAIN.ERB"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	var first []byte
	for range 10 {
		result, err := AnalyzeWithOptions(root, Options{Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		proved := false
		for _, diagnostic := range result.Diagnostics {
			proved = proved || diagnostic.Code == "ERA200" && diagnostic.Line == 6 && diagnostic.Proof != nil
		}
		if !proved {
			t.Fatal("fixture did not exercise proof reporting")
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = encoded
		} else if !bytes.Equal(first, encoded) {
			t.Fatalf("proof-bearing result changed between identical analyses:\n%s\n%s", first, encoded)
		}
	}
}
