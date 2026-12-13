package analysis

import (
	"strings"
	"testing"
)

func TestLoaderOrderExcludesSameFileMutations(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n",
		"a.erb":      "@F1(ARG=GETNUM(ITEMPRICE,\"\",++USER_X))\nRETURN\n@F2(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n",
		"b.erb":      "@F3(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@F4\nRETURN\n",
	})
	foundSame := false
	for _, d := range result.Candidates {
		if d.Code != "ERA176" || !strings.Contains(d.Message, "division or remainder by zero") {
			continue
		}
		if strings.HasSuffix(d.At.File, "a.erb") && d.At.Line == 3 {
			foundSame = true
		} else {
			t.Fatalf("cross-file value was treated as certain: %#v", result.Candidates)
		}
	}
	if !foundSame {
		t.Fatalf("same-file effects were not retained: %#v", result.Candidates)
	}
}

func TestLoaderOrderKeepsSameFileOverwriteWithMultipleSources(t *testing.T) {
	result := analyzeCleanInitialValueFiles(t, map[string]string{
		"global.erh": "#DIM USER_X = 0\n#DIM USER_Y = 0\n",
		"a.erb":      "@F1(ARG=GETNUM(ITEMPRICE,\"\",SETVAR(\"USER_X\",1)))\nRETURN\n@F2(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n",
		"b.erb":      "@F3(ARG=GETNUM(ITEMPRICE,\"\",++USER_X))\nRETURN\n@F4(ARG=GETNUM(ITEMPRICE,\"\",++USER_Y))\nRETURN\n@F5(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n",
	})
	foundOverwrite := false
	for _, d := range result.Candidates {
		if d.Code != "ERA176" || !strings.Contains(d.Message, "division or remainder by zero") {
			continue
		}
		if strings.HasSuffix(d.At.File, "a.erb") && d.At.Line == 3 {
			foundOverwrite = true
		} else {
			t.Fatalf("cross-file value was treated as certain: %#v", result.Candidates)
		}
	}
	if !foundOverwrite {
		t.Fatalf("same-file overwrite was not retained: %#v", result.Candidates)
	}
}
