package analysis

import (
	"strings"
	"testing"
)

func TestAmbiguousPrivateNameKeepsPossibleInitializerEffects(t *testing.T) {
	for _, test := range []struct {
		engine, command, name, operand string
		want                           bool
	}{
		{"common", "#dims", "User_ı", "++USER_X", false},
		{"common", "#dims", "user_ſ", "++USER_X", false},
		{"common", "#dims", "USER_Q", "++USER_X", false},
		{"common", "#DIM", "User_ı", "++USER_X", false},
		{"emuera-em", "#dims", "User_ı", "++USER_X", false},
		{"emuera-em", "#dims", "User_ı", "USER_X+1", true},
	} {
		source := "\ufeff@USER_A\n" + test.command + " " + test.name + "=GETNUM(ITEMPRICE,\"\"," + test.operand + ")\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFilesForEngine(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source}, test.engine)
		got := false
		for _, c := range result.Candidates {
			got = got || c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero")
		}
		if got != test.want {
			t.Errorf("%s %s %s %s: division=%v, want %v: %#v", test.engine, test.command, test.name, test.operand, got, test.want, result.Candidates)
		}
	}
}

func TestUnsortedPrivateEffectsPreserveIndependentValues(t *testing.T) {
	for _, test := range []struct {
		name, a, b, divisor string
		want                bool
	}{
		{"independent x", "GETNUM(ITEMPRICE,\"\",++USER_X)", "GETNUM(ITEMPRICE,\"\",++USER_Y)", "USER_X-1", true},
		{"independent y", "GETNUM(ITEMPRICE,\"\",++USER_X)", "GETNUM(ITEMPRICE,\"\",++USER_Y)", "USER_Y-1", true},
		{"independent pure wrapper", "GETNUM(ITEMPRICE,\"\",++USER_X+ABS(1))", "GETNUM(ITEMPRICE,\"\",++USER_Y)", "USER_X-1", true},
		{"overlapping writers", "GETNUM(ITEMPRICE,\"\",++USER_X)", "GETNUM(ITEMPRICE,\"\",++USER_X)", "USER_X-1", false},
		{"dependent read", "GETNUM(ITEMPRICE,\"\",++USER_X)", "GETNUM(ITEMPRICE,\"\",USER_X && ++USER_Y)", "USER_Y-1", false},
		{"indirect read", "GETNUM(ITEMPRICE,\"\",++USER_X)", "GETNUM(ITEMPRICE,\"\",GETVAR(\"USER_X\") && ++USER_Y)", "USER_Y-1", false},
		{"resource guard", "GETNUM(ITEMPRICE,\"\",DT_CREATE(\"t\"))", "GETNUM(ITEMPRICE,\"\",DT_COLUMN_ADD(\"t\",\"new\",1,++USER_Y))", "USER_Y-1", false},
	} {
		for _, reverse := range []bool{false, true} {
			a, b := test.a, test.b
			if reverse {
				a, b = b, a
			}
			files := map[string]string{
				"emuera.config": "Sort filenames:NO\n",
				"global.erh":    "#DIM USER_X=0\n#DIM USER_Y=0\n",
				"a.erb":         "@USER_A\n#DIM USER_P=" + a + "\nRETURN\n",
				"b.erb":         "@USER_B\n#DIM USER_Q=" + b + "\nRETURN\n",
				"z.erb":         "@USER_C(ARG=GETNUM(ITEMPRICE,\"\",1/(" + test.divisor + ")))\nRETURN\n@MAIN\nRETURN\n",
			}
			result := analyzeInitialValueFiles(t, files)
			got := false
			for _, c := range result.Candidates {
				got = got || c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero")
			}
			if got != test.want {
				t.Errorf("%s reverse=%v: division=%v, want %v: %#v", test.name, reverse, got, test.want, result.Candidates)
			}
		}
	}
}

func TestUnsortedPrivateInitializerFrontierUsesForeignReads(t *testing.T) {
	for _, test := range []struct {
		name, first, divisor string
		want                 bool
	}{
		{"foreign read may fail", "1/USER_X", "USER_Y-1", false},
		{"certain early fault", "1/0", "USER_Y", true},
	} {
		for _, reverse := range []bool{false, true} {
			writer, reader := "a.erb", "b.erb"
			if reverse {
				writer, reader = reader, writer
			}
			files := map[string]string{
				"emuera.config": "Sort filenames:NO\n",
				"global.erh":    "#DIM USER_X=0\n#DIM USER_Y=0\n",
				writer:          "@USER_A\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",++USER_X)\nRETURN\n",
				reader:          "@USER_B\n#DIM USER_Q,2=GETNUM(ITEMPRICE,\"\"," + test.first + "),GETNUM(ITEMPRICE,\"\",++USER_Y)\nRETURN\n",
				"z.erb":         "@USER_C(ARG=GETNUM(ITEMPRICE,\"\",1/(" + test.divisor + ")))\nRETURN\n@MAIN\nRETURN\n",
			}
			result := analyzeInitialValueFiles(t, files)
			got := false
			for _, c := range result.Candidates {
				got = got || c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero")
			}
			if got != test.want {
				t.Errorf("%s reverse=%v: division=%v, want %v: %#v", test.name, reverse, got, test.want, result.Candidates)
			}
		}
	}
}

func TestUnsortedPrivateEffectsRespectRuntimeAvailability(t *testing.T) {
	files := map[string]string{
		"emuera.config": "Sort filenames:NO\n",
		"global.erh":    "#DIM USER_X=0\n#DIM USER_Y=0\n",
		"a.erb":         "@USER_A\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",++USER_X)\nRETURN\n",
		"b.erb":         "@USER_B\n#DIM USER_Q=GETNUM(ITEMPRICE,\"\",++USER_Y)\nRETURN\n",
		"z.erb":         "@USER_C(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n",
	}
	result := analyzeInitialValueFilesForEngine(t, files, "common")
	for _, c := range result.Candidates {
		if c.Code == "ERA176" && strings.Contains(c.Message, "division or remainder by zero") {
			t.Fatalf("runtime-specific initializer was treated as definite: %#v", result.Candidates)
		}
	}
}
