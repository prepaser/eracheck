package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestNestedHashDirectoryLoaderEffects(t *testing.T) {
	for _, test := range []struct {
		name, directory, engine string
		divisor                 int
		fault                   bool
	}{
		{"nested-safe", "ERB/#a/#b", "emuera-em", 1, false},
		{"nested-fault", "ERB/#a/#b", "emuera-em", 2, true},
		{"three-hashes-fault", "ERB/#a/#b/#c", "emuera-em", 3, true},
		{"three-hashes-safe", "ERB/#a/#b/#c", "emuera-em", 2, false},
		{"single-fault", "ERB/#a", "emuera-em", 1, true},
		{"single-safe", "ERB/#a", "emuera-em", 2, false},
		{"common-conservative", "ERB/#a/#b", "common", 1, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := fmt.Sprintf("@USER_F\n#DIM USER_X=GETNUM(ITEMPRICE,\"\",++USER_G)\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_G-%d)))\nRETURN\n@MAIN\nRETURN\n", test.divisor)
			result := analyzeSemanticFiles(t, test.engine, map[string]string{
				"emuera.config":              "Search subfolders:YES\nSearchSubdirectory:YES\nSort filenames:YES\nSortWithFilename:YES\nReduce argument on load:NO\nReduceArgumentOnLoad:NO\n",
				"ERB/global.erh":             "#DIM GLOBAL USER_G=0\n",
				test.directory + "/main.erb": body,
			})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault=%v, want %v: %#v", got, test.fault, result.Candidates)
			}
			for _, issue := range result.Candidates {
				if strings.Contains(strings.ToLower(issue.Message), "duplicate") {
					t.Fatalf("replayed source produced duplicate declaration: %#v", issue)
				}
			}
		})
	}
}

func TestNestedHashEffectsWithUnrelatedFile(t *testing.T) {
	for _, offset := range []int{1, 2} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			body := fmt.Sprintf("@USER_F\n#DIM USER_X=GETNUM(ITEMPRICE,\"\",++USER_G)\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_G-%d)))\nRETURN\n", offset)
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"emuera.config":      "Search subfolders:YES\nSort filenames:YES\nReduce argument on load:NO\n",
				"ERB/global.erh":     "#DIM GLOBAL USER_G=0\n#DIM GLOBAL USER_OTHER=0\n",
				"ERB/#a/#b/main.erb": body,
				"ERB/other.erb":      "@OTHER(ARG=GETNUM(ITEMPRICE,\"\",1/USER_OTHER))\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != (offset == 2) {
				t.Fatalf("repeated initializer fault=%v: %#v", got, result.Candidates)
			}
			if !hasDefaultErrorAt(result, 1, "division or remainder by zero") {
				t.Fatalf("unrelated known fact was lost: %#v", result.Candidates)
			}
		})
	}
}

func TestNestedHashEffectsWithInterveningInitializerAreConservative(t *testing.T) {
	for _, offset := range []int{1, 2} {
		body := fmt.Sprintf("@USER_F\n#DIM USER_X=GETNUM(ITEMPRICE,\"\",++USER_G)\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_G-%d)))\nRETURN\n", offset)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
			"emuera.config":      "Search subfolders:YES\nSort filenames:YES\nReduce argument on load:NO\n",
			"ERB/global.erh":     "#DIM GLOBAL USER_G=0\n",
			"ERB/#a/#b/main.erb": body,
			"ERB/other.erb":      "@OTHER\n#DIM USER_Y=GETNUM(ITEMPRICE,\"\",++USER_G)\nRETURN\n",
		})
		if hasDefaultErrorAt(result, 4, "division or remainder by zero") {
			t.Fatalf("offset %d: uncertain repeat was made exact: %#v", offset, result.Candidates)
		}
	}
}
