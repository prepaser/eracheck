package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func BenchmarkLongLogicalAnalysis(b *testing.B) {
	source := "@MAIN\n#DIM USER_X\nUSER_X = RAND(2)\nIF " + strings.Repeat("USER_X || ", 511) + "USER_X\nPRINTL body\nENDIF\n"
	root := b.TempDir()
	mustWriteFile(b, filepath.Join(root, testMainFile), []byte(source), 0o600)
	b.ReportAllocs()
	for b.Loop() {
		result, err := AnalyzeWithOptions(root, model.Config{})
		if err != nil {
			b.Fatal(err)
		}
		if result.Errors != 0 {
			b.Fatalf("invalid benchmark fixture: %+v", result.Diagnostics)
		}
	}
}
