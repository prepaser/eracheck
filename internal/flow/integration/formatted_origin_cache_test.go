package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedOriginCacheAfterMutation(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nUSER_N = 0\n" +
		"USER_S = \\@USER_N?yes#no\\@\nIF USER_N == 0\nPRINTL yes\nENDIF\n" +
		"USER_N = 1\nUSER_S = \\@USER_N?yes#no\\@\nIF USER_N == 0\nPRINTL yes\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{6: "provably true", 11: "provably false"}
	for _, d := range result.Diagnostics {
		if d.Code == "ERA200" && strings.Contains(d.Message, want[d.Line]) && want[d.Line] != "" {
			delete(want, d.Line)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing condition diagnostics %v: %+v", want, result.Diagnostics)
	}
}
