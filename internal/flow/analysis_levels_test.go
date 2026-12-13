package flow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalysisLevelExecutionBoundaries(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@ZERO\n#FUNCTION\nRETURNF 0\n@MAIN\n#DIM X\nX = 1 / ZERO()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
		t.Run(level, func(t *testing.T) {
			project, err := analyzeProject(root, Options{AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			result := project.result.Public()
			metrics := make(map[string]uint64)
			for _, entry := range AnalysisMetrics(result) {
				metrics[entry.Name] = entry.Value
			}
			local := level == "medium" || level == "heavy" || level == "full"
			summary := level == "heavy" || level == "full"
			if (metrics["cfg-nodes/op"] > 0) != local || (metrics["summary-transfers/op"] > 0) != summary || (metrics["form-rounds/op"] > 0) != (level == "full") {
				t.Fatalf("unexpected stages at %s: %v", level, metrics)
			}
			if !local && (project.sourceView != nil || project.dynamicExpressions != nil || project.runtimeProof != nil) {
				t.Fatal("low level retained flow state")
			}
			got := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line == 6 {
					got = true
					break
				}
			}
			if got != summary {
				t.Fatalf("summary precision = %v, want %v: %#v", got, summary, result.Diagnostics)
			}
		})
	}
}
