package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalLabelPaths(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		defines      map[string]bool
		live         []int
		dead         []int
	}{
		{name: "optional unknown", source: "@MAIN\nTRYGOTO TARGET\nPRINTL fallback\nRETURN\n[IF FEATURE]\n$TARGET\nPRINTL target\n[ENDIF]\nRETURN\n", live: []int{3, 7}},
		{name: "optional absent", source: "@MAIN\nTRYGOTO TARGET\nPRINTL fallback\nRETURN\n[IF FEATURE]\n$TARGET\nPRINTL target\n[ENDIF]\nRETURN\n", defines: map[string]bool{"OTHER": true}, live: []int{3}},
		{name: "optional present", source: "@MAIN\nTRYGOTO TARGET\nPRINTL fallback\nRETURN\n[IF FEATURE]\n$TARGET\nPRINTL target\n[ENDIF]\nRETURN\n", defines: map[string]bool{"FEATURE": true}, live: []int{7}, dead: []int{3}},
		{name: "alternative targets", source: "@MAIN\nGOTO TARGET\n[IF FEATURE]\n$TARGET\nPRINTL first\nRETURN\n[ELSE]\n$TARGET\nPRINTL second\nRETURN\n[ENDIF]\n", live: []int{5, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("\ufeff"+tc.source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", Defines: tc.defines})
			if err != nil {
				t.Fatal(err)
			}
			unreachable := func(line int) bool {
				for _, d := range result.Diagnostics {
					if d.Code != "ERA200" {
						continue
					}
					start, end := 0, 0
					if at := strings.Index(d.Message, "lines "); at >= 0 {
						_, _ = fmt.Sscanf(d.Message[at:], "lines %d-%d", &start, &end)
					}
					if start <= line && line <= end {
						return true
					}
				}
				return false
			}
			for _, line := range tc.live {
				if unreachable(line) {
					t.Fatalf("line %d is reachable: %+v", line, result.Diagnostics)
				}
			}
			for _, line := range tc.dead {
				if !unreachable(line) {
					t.Fatalf("line %d is unreachable: %+v", line, result.Diagnostics)
				}
			}
		})
	}
}
