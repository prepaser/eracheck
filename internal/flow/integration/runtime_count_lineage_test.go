package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestConditionalCountLineage(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
		tail  string
		want  bool
	}{
		{"five contributions", 5, "", true},
		{"six contributions", 6, "", false},
		{"unknown write", 5, "CALLFORM %ARGS%\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var source strings.Builder
			source.WriteString("@MAIN\n#DIM VALUE\nVALUE = 0\n")
			for i := 0; i < test.count; i++ {
				fmt.Fprintf(&source, "SIF FLAG:%d\nVALUE += 1\n", i)
			}
			source.WriteString(test.tail)
			line := strings.Count(source.String(), "\n") + 1
			source.WriteString("IF VALUE >= 6 && FLAG:9\nPRINTL branch\nENDIF\n")
			result := analyzeMain(t, []byte(source.String()), 0o644, Options{})
			if got := era200Lines(result)[line]; got != test.want {
				t.Fatalf("got %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
