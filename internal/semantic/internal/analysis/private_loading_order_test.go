package analysis

import (
	"strings"
	"testing"
)

func TestPrivateInitializerUsesEarlierEffects(t *testing.T) {
	for _, tc := range []struct {
		first string
		fault bool
	}{{"++USER_X", false}, {"USER_X+1", true}} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": "@MAIN\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",++USER_X)\n#DIM USER_A,2=GETNUM(ITEMPRICE,\"\"," + tc.first + "),GETNUM(ITEMPRICE,\"\",1/(USER_X-1))\nRETURN\n"})
		got := false
		for _, c := range result.Candidates {
			if c.At.Line == 3 && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("first=%s: fault=%v; candidates=%#v", tc.first, got, result.Candidates)
		}
	}
}

func TestUnknownPrivateInitializerWidensLaterEffects(t *testing.T) {
	for _, tc := range []struct {
		first, last string
		fault       bool
	}{{"RAND(1)", "++USER_X", false}, {"ABS(1)", "++USER_X", false}, {"RAND(1)", "USER_X+1", true}} {
		source := "@USER_A\n#DIM USER_A0,2=GETNUM(ITEMPRICE,\"\"," + tc.first + "),GETNUM(ITEMPRICE,\"\"," + tc.last + ")\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		got := false
		for _, c := range result.Candidates {
			if c.At.Line == 4 && c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("%s/%s: fault=%v; candidates=%#v", tc.first, tc.last, got, result.Candidates)
		}
	}
}

func TestAmbiguousPrivateDeclarationDoesNotCertifyEffects(t *testing.T) {
	source := "@USER_A\n#dims USER_P=GETNUM(ITEMPRICE,\"\",++USER_X)\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n"
	result := analyzeInitialValueFilesForEngine(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source}, "common")
	for _, c := range result.Candidates {
		if c.At.Line == 4 && c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
			t.Fatalf("possible effect lost: %#v", result.Candidates)
		}
	}
}

func TestPrivateEffectsRespectUnsortedFileOrder(t *testing.T) {
	for _, tc := range []struct {
		sort, a, b string
		fault      bool
	}{
		{"NO", "++USER_X", "USER_X && ++USER_X", false},
		{"NO", "USER_X && ++USER_X", "++USER_X", false},
		{"YES", "++USER_X", "USER_X && ++USER_X", false},
		{"YES", "USER_X && ++USER_X", "++USER_X", true},
	} {
		files := map[string]string{"emuera.config": "Sort filenames:" + tc.sort + "\n", "global.erh": "#DIM USER_X=0\n", "a.erb": "@USER_A\n#DIM USER_P=GETNUM(ITEMPRICE,\"\"," + tc.a + ")\nRETURN\n", "b.erb": "@USER_B\n#DIM USER_Q=GETNUM(ITEMPRICE,\"\"," + tc.b + ")\nRETURN\n", "z.erb": "@USER_C(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"}
		result := analyzeInitialValueFiles(t, files)
		got := false
		for _, c := range result.Candidates {
			if c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("sort=%s a=%s: fault=%v; candidates=%#v", tc.sort, tc.a, got, result.Candidates)
		}
	}
}

func TestOuterMethodCheckWaitsForNestedConstruction(t *testing.T) {
	for _, tc := range []struct {
		source               string
		wantInner, wantOuter bool
	}{
		{`POWER(SQRT("x"),1,2)`, true, false},
		{`POWER(SQRT(1),1,2)`, false, true},
		{`POWER(SQRT("x"),1)`, true, false},
		{`POWER(ABS(1,2),1,2)`, true, false},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_A=" + tc.source + "\n"})
		inner, outer := false, false
		for _, c := range result.Candidates {
			if c.Code == "ERA178" {
				inner = inner || strings.Contains(c.Message, "SQRT") || strings.Contains(c.Message, "ABS")
				outer = outer || strings.Contains(c.Message, "POWER")
			}
		}
		if inner != tc.wantInner || outer != tc.wantOuter {
			t.Fatalf("%s: inner=%v outer=%v; candidates=%#v", tc.source, inner, outer, result.Candidates)
		}
	}
}

func TestUnsortedPrivateInitializerDoesNotAssumeOtherFileOrder(t *testing.T) {
	for _, tc := range []struct {
		sort           string
		writer, reader string
		fault          bool
	}{{"NO", "a.erb", "b.erb", false}, {"NO", "b.erb", "a.erb", false}, {"YES", "a.erb", "b.erb", false}, {"YES", "b.erb", "a.erb", true}} {
		files := map[string]string{"emuera.config": "Sort filenames:" + tc.sort + "\n", "global.erh": "#DIM USER_X=0\n", tc.writer: "@USER_A\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",++USER_X)\nRETURN\n", tc.reader: "@USER_B\n#DIM USER_Q=GETNUM(ITEMPRICE,\"\",1/USER_X)\nRETURN\n"}
		result := analyzeInitialValueFiles(t, files)
		got := false
		for _, c := range result.Candidates {
			if c.Code == "ERA170" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("sort=%s: fault=%v; candidates=%#v", tc.sort, got, result.Candidates)
		}
	}
}

func TestPrivateConstructionCannotResolveLabelPrivateName(t *testing.T) {
	for _, tc := range []struct {
		tail  string
		fault bool
	}{{"USER_C", true}, {"1", false}} {
		source := "@USER_A\n#DIM CONST USER_C=1\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",++USER_X+" + tc.tail + ")\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		got := false
		for _, c := range result.Candidates {
			if c.At.Line == 5 && c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("tail=%s fault=%v: %#v", tc.tail, got, result.Candidates)
		}
	}
}

func TestPrivateDimensionStopsAtNullMediator(t *testing.T) {
	for _, tc := range []struct {
		second string
		fault  bool
	}{{`GETNUM(ITEMPRICE,"",++USER_X)`, true}, {"1", true}} {
		source := "@USER_A\n#DIM USER_A0,GETNUM(ITEMPRICE,\"\",++USER_X)," + tc.second + "\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		got := false
		for _, c := range result.Candidates {
			if c.At.Line == 4 && c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("second=%s fault=%v: %#v", tc.second, got, result.Candidates)
		}
	}
}

func TestUnsortedSourcesPreserveSameFilePrivateOrder(t *testing.T) {
	for _, tc := range []struct {
		first, second string
		fault         bool
	}{
		{`#DIM USER_P=GETNUM(ITEMPRICE,"",++USER_X)`, `#DIM USER_Q=GETNUM(ITEMPRICE,"",1/USER_X)`, false},
		{`#DIM USER_Q=GETNUM(ITEMPRICE,"",1/USER_X)`, `#DIM USER_P=GETNUM(ITEMPRICE,"",++USER_X)`, true},
	} {
		files := map[string]string{"global.erh": "#DIM USER_X=0\n", "a.erb": "@USER_A\n" + tc.first + "\n" + tc.second + "\nRETURN\n", "b.erb": "@OTHER\nRETURN\n"}
		result := analyzeInitialValueFiles(t, files)
		got := false
		for _, c := range result.Candidates {
			if c.Code == "ERA170" && strings.Contains(c.Message, "division or remainder by zero") {
				got = true
			}
		}
		if got != tc.fault {
			t.Fatalf("first=%s fault=%v; candidates=%#v", tc.first, got, result.Candidates)
		}
	}
}
