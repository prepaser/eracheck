package integration

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestForAccessUsesProgressionAndEarlierExits(t *testing.T) {
	for _, tc := range []struct {
		name, loop, before string
		want               bool
	}{
		{"break at access", "FOR USER_I,-3,3", "SIF USER_I==0\nBREAK\n", false},
		{"break later", "FOR USER_I,-3,3", "SIF USER_I>0\nBREAK\n", true},
		{"continue at access", "FOR USER_I,-3,3", "SIF USER_I==0\nCONTINUE\n", false},
		{"continue before break", "FOR USER_I,-2,5", "SIF USER_I<0\nCONTINUE\nSIF USER_I<0\nBREAK\n", true},
		{"positive stride skips zero", "FOR USER_I,-1,4,2", "", false},
		{"positive stride reaches zero", "FOR USER_I,0,4,2", "", true},
		{"negative stride skips zero", "FOR USER_I,1,-4,-2", "", false},
		{"negative stride reaches zero", "FOR USER_I,0,-4,-2", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_I\n#DIM USER_A,3\n" + tc.loop + "\n" + tc.before + "IF USER_I==0\nUSER_A:(-1*USER_I-2)=0\nENDIF\nNEXT\nRETURN\n"
			result := analyzeSource(t, source, Options{})
			line := 6 + strings.Count(tc.before, "\n")
			count := 0
			for _, d := range result.Diagnostics {
				if d.Code == "ERA138" || d.Code == "ERA164" {
					if d.Code != "ERA164" || d.Line != line {
						t.Fatalf("unexpected index diagnostic: %+v", d)
					}
					count++
				}
			}
			if (count == 1) != tc.want || count > 1 {
				t.Fatalf("index count = %d, want %v: %+v", count, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestForAccessAfterUncertainBreak(t *testing.T) {
	source := "@MAIN\n#DIM USER_I\n#DIM USER_A,3\n#DIM USER_Q\nUSER_Q=RAND:2\nFOR USER_I,-3,3\nSIF USER_Q\nBREAK\nIF USER_I==0\nUSER_A:(-1*USER_I-2)=0\nENDIF\nNEXT\nRETURN\n"
	result := analyzeSource(t, source, Options{})
	if !slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool { return d.Code == "ERA138" && d.Line == 10 }) {
		t.Fatalf("reachable access lost ERA138: %+v", result.Diagnostics)
	}
}

func TestForAccessWithOtherStatements(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
		start               int
		want                int
	}{
		{"array after unreachable", "", "USER_A:0=1\n", -1, 0},
		{"array before unreachable", "USER_A:0=1\n", "", -1, 0},
		{"scalar before unreachable", "USER_X=1\n", "", -1, 0},
		{"output before unreachable", "PRINTL safe\n", "", -1, 0},
		{"repeated unreachable", "", "IF USER_I==0\nUSER_A:(-1*USER_I-2)=0\nENDIF\n", -1, 0},
		{"array after reachable", "", "USER_A:0=1\n", 0, 1},
		{"array before reachable", "USER_A:0=1\n", "", 0, 1},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_I\n#DIM USER_A,3\n#DIM USER_X\nFOR USER_I,%d,4,2\n%sIF USER_I==0\nUSER_A:(-1*USER_I-2)=0\nENDIF\n%sNEXT\nRETURN\n", tc.start, tc.before, tc.after)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed"})
				count := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA138" || diagnostic.Code == "ERA164" {
						if diagnostic.Code != "ERA164" || diagnostic.Line != 7+strings.Count(tc.before, "\n") {
							t.Fatalf("unexpected index diagnostic: %+v", diagnostic)
						}
						count++
					}
				}
				if count != tc.want {
					t.Fatalf("index diagnostic count = %d, want %d: %+v", count, tc.want, result.Diagnostics)
				}
			})
		}
	}
}
