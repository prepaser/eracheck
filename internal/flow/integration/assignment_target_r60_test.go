package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentTargetRuntimeFailure(t *testing.T) {
	for _, tc := range []struct {
		name, assignment string
		divisor          int
		wantTarget       bool
		wantFollowing    bool
	}{
		{"target zero", `USER_A:(1/USER_Z)=0`, 0, true, false},
		{"target safe", `USER_A:(1/USER_Z)=0`, 1, false, true},
		{"rhs zero first", `USER_A:(1/USER_Z)=1/USER_Z`, 0, true, false},
		{"fixed target", `USER_A:0=0`, 0, false, true},
	} {
		for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,8\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=%d\nUSER_N=0\n%s\nPRINTV 1/USER_N\nRETURN\n", tc.divisor, tc.assignment)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 7) != tc.wantTarget || hasDiagnostic(result, "ERA146", 8) != tc.wantFollowing {
					t.Fatalf("incorrect failure order: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestCachedMetadataAssignmentTargetFailure(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		divisor                   int
		wantTarget, wantFollowing bool
	}{
		{"zero", 0, true, false},
		{"safe", 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,8\n#DIM USER_X\n#DIM USER_Z\n#DIM USER_N\nUSER_X=0\nUSER_Z=%d\nUSER_N=0\nUSER_A:(1/USER_Z)=GETNUM(USER_A,\"key\",++USER_X)\nPRINTV 1/USER_N\nRETURN\n", tc.divisor)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 9) != tc.wantTarget || hasDiagnostic(result, "ERA146", 10) != tc.wantFollowing {
				t.Fatalf("incorrect failure order: %+v", result.Diagnostics)
			}
		})
	}
}

func TestAssignmentTargetRuntimeBounds(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		index                     int
		wantBounds, wantFollowing bool
	}{
		{"negative", -1, true, false},
		{"past end", 8, true, false},
		{"valid", 0, false, true},
	} {
		for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,8\n#DIM USER_I\n#DIM USER_Z\nUSER_I=%d\nUSER_Z=0\nUSER_A:USER_I=0\nPRINTV 1/USER_Z\nRETURN\n", tc.index)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA138", 7) != tc.wantBounds || hasDiagnostic(result, "ERA146", 8) != tc.wantFollowing {
					t.Fatalf("incorrect failure order: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestAssignmentTargetConstructionBoundsPrecedeRHS(t *testing.T) {
	for _, tc := range []struct {
		name, index              string
		wantBounds, wantDivision bool
	}{
		{"past end", "8", true, false},
		{"negative", "-1", true, false},
		{"valid", "0", false, true},
	} {
		for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,8\n#DIM USER_Z\nUSER_Z=0\nUSER_A:%s=1/USER_Z\nRETURN\n", tc.index)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA138", 5) != tc.wantBounds || hasDiagnostic(result, "ERA146", 5) != tc.wantDivision {
					t.Fatalf("incorrect construction order: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestAssignmentTargetConstantFailurePrecedesRHS(t *testing.T) {
	for _, tc := range []struct {
		name, index, rhs         string
		wantBounds, wantDivision bool
	}{
		{"out of bounds", "8", "1/0", true, false},
		{"negative", "-1", "1/0", true, false},
		{"valid", "0", "1/0", false, true},
		{"nested failure", "8", "ABS(1/0)", true, false},
		{"nested valid target", "0", "ABS(1/0)", false, true},
	} {
		for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_A,8\nUSER_A:%s=%s\nRETURN\n", tc.index, tc.rhs)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA138", 3) != tc.wantBounds || hasDiagnostic(result, "ERA146", 3) != tc.wantDivision {
					t.Fatalf("incorrect construction order: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestAssignmentTargetRuntimeBoundsFollowRHSConstruction(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_A,8\n#DIM USER_I\nUSER_I=8\nUSER_A:USER_I=1/0\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA138", 5) || !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("incorrect construction order: %+v", result.Diagnostics)
			}
		})
	}
}
