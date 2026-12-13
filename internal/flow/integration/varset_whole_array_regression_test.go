package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestVarsetWholeArrayEffects(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		fault        bool
	}{
		{"rank-one omitted bounds", "#DIM USER_A,2\nUSER_A:0=1\nVARSET USER_A,0\nPRINTV 1/USER_A:0\n", true},
		{"rank-one nonzero fill", "#DIM USER_A,2\nUSER_A:0=0\nVARSET USER_A,1\nPRINTV 1/USER_A:0\n", false},
		{"rank-two omitted bounds", "#DIM USER_A,2,2\nUSER_A:0:0=1\nVARSET USER_A,0\nPRINTV 1/USER_A:0:0\n", true},
		{"rank-two ignored bounds", "#DIM USER_A,2,2\nUSER_A:0:0=1\nVARSET USER_A:0:0,0,1,1\nPRINTV 1/USER_A:0:0\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "main.erb"), []byte("@MAIN\n"+tc.source+"RETURN\n"), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != tc.fault {
				t.Fatalf("ERA146=%v, diagnostics=%+v", found, result.Diagnostics)
			}
		})
	}
}
