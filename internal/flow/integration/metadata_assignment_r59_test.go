package integration

import (
	"fmt"
	"github.com/prepaser/eracheck/internal/model"
	"path/filepath"
	"testing"
)

func TestCachedMetadataAssignmentSelector(t *testing.T) {
	for _, tc := range []struct {
		name, load, assignment         string
		wantZero, forbidOne, forbidTwo bool
	}{
		{"cached", "YES", `USER_A:(++USER_X)=GETNUM(USER_A,"key",++USER_X)`, false, false, true},
		{"constant selector", "YES", `USER_A:1=GETNUM(USER_A,"key",++USER_X)`, true, true, true},
		{"lazy construction", "NO", `USER_A:(++USER_X)=GETNUM(USER_A,"key",++USER_X)`, false, false, false},
		{"dynamic key", "YES", `USER_A:(++USER_X)=GETNUM(USER_A,USER_S,++USER_X)`, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+tc.load+"\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,4\n#DIM USER_X\n#DIM USER_Z\n#DIMS USER_S\nUSER_X=0\nUSER_Z=0\nUSER_S '= value\n%s\nIF USER_X==0\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", tc.assignment)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 11) != tc.wantZero || tc.forbidOne && hasDiagnostic(result, "ERA146", 14) || tc.forbidTwo && hasDiagnostic(result, "ERA146", 17) {
				t.Fatalf("incorrect selector effects: %+v", result.Diagnostics)
			}
		})
	}
}
