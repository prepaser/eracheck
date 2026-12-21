package integration

import (
	"fmt"
	"strings"
	"testing"
)

func loaderFunction(name, source string) string {
	return fmt.Sprintf("@%s(ARG=GETNUM(ITEMPRICE,\"KEY\",%s))\n#FUNCTION\nRETURNF ARG\n", name, source)
}

func TestLoaderDefaultConditionalArguments(t *testing.T) {
	for _, test := range []struct {
		name, setup, expression, config string
		fault                           bool
	}{
		{"allsames skipped", "0", `ALLSAMES(0,1,1/USER_X)`, "", false},
		{"allsames evaluated", "0", `ALLSAMES(0,0,1/USER_X)`, "", true},
		{"different strings skipped", "0", `ALLSAMES("a","b",TOSTR(1/USER_X))`, "", false},
		{"equal strings evaluated", "0", `ALLSAMES("a","a",TOSTR(1/USER_X))`, "", true},
		{"empty unicode skipped", "0", `ENCODETOUNI("",1/USER_X)`, "", false},
		{"nonempty unicode evaluated", "0", `ENCODETOUNI("a",1/USER_X)`, "", true},
		{"missing table skipped", "0", `DT_COLUMN_ADD("t","new",1/USER_X)`, "", false},
		{"existing column skipped", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","id",1/USER_X)`, "", false},
		{"new column evaluated", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",1/USER_X)`, "", true},
		{"disposed graphics skipped", `GDISPOSE(12345)`, `GSETCOLOR(12345,1/USER_X,0,0)`, "", false},
		{"graphics id evaluated", `GDISPOSE(12345)`, `GSETCOLOR(1/USER_X,0,0,0)`, "", true},
		{"missing xml path skipped", "0", `XML_REPLACE(0,TOSTR(1/USER_X),"<x/>")`, "", false},
		{"xml payload evaluated", "0", `XML_REPLACE(0,"/root",TOSTR(1/USER_X))`, "", true},
		{"missing xml set path", "0", `XML_SET(0,TOSTR(1/USER_X),"v")`, "", false},
		{"present xml set path", `XML_DOCUMENT(0,"<root/>")`, `XML_SET(0,TOSTR(1/USER_X),"v")`, "", true},
		{"disabled special character skipped", "0", `GETCHARA(0,1/USER_X)`, "Allow SP characters:NO\n", false},
		{"enabled special character evaluated", "0", `GETCHARA(0,1/USER_X)`, "Allow SP characters:YES\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh":    "#DIM USER_X=0\n",
				"emuera.config": test.config,
				"main.erb":      loaderFunction("SETUP", test.setup) + loaderFunction("CHECK", test.expression) + "@MAIN\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderConditionalArgumentEffects(t *testing.T) {
	for _, test := range []struct {
		name, setup, expression, config string
		value                           int
	}{
		{"allsames skipped", "0", `ALLSAMES(0,1,++USER_X)`, "", 0},
		{"allsames evaluated", "0", `ALLSAMES(0,0,++USER_X)`, "", 1},
		{"allsames uncertain", "0", `ALLSAMES(RAND(2),1,++USER_X)`, "", -1},
		{"empty unicode skipped", "0", `ENCODETOUNI("",++USER_X)`, "", 0},
		{"nonempty unicode evaluated", "0", `ENCODETOUNI("ab",++USER_X)`, "", 1},
		{"existing column skipped", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","id",++USER_X)`, "", 0},
		{"new column evaluated", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",++USER_X)`, "", 1},
		{"disabled special character", "0", `GETCHARA(0,++USER_X)`, "Allow SP characters:NO\n", 0},
		{"enabled special character", "0", `GETCHARA(0,++USER_X)`, "Allow SP characters:YES\n", 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
					"global.erh":    "#DIM USER_X=0\n",
					"emuera.config": test.config,
					"main.erb":      loaderFunction("SETUP", test.setup) + loaderFunction("MUTATE", test.expression) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n",
				})
				want := test.value == offset
				if got := hasDefaultErrorAt(result, 7, "division or remainder by zero"); got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderSkipsUncalledUserMethod(t *testing.T) {
	source := loaderFunction("MUTATE", `ALLSAMES(0,1,SIDE())`) + loaderFunction("CHECK", "1/USER_X") + "@SIDE\n#FUNCTION\nUSER_X=1\nRETURNF 0\n@MAIN\nRETURN\n"
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
	if !hasDefaultErrorAt(result, 4, "division or remainder by zero") {
		t.Fatalf("unreached user method changed loader state: %#v", result.Candidates)
	}
}

func TestLoaderMaybeFaultBeforeLaterArgument(t *testing.T) {
	for _, test := range []struct {
		name, globalX, setup, first, divisor string
		fault                                bool
	}{
		{"possible prior failure", "0", "RAND(2)&&++USER_X", "1/USER_X", "USER_Y-1", false},
		{"unknown safe value", "0", "RAND(2)&&++USER_X", "USER_X", "USER_Y-1", true},
		{"definitely succeeds", "1", "0", "1/USER_X", "USER_Y-1", true},
		{"definitely fails", "0", "0", "1/USER_X", "USER_Y", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("SETUP", test.setup) + loaderFunction("MAYBE", "ALLSAMES("+test.first+",++USER_Y)") + loaderFunction("CHECK", "1/("+test.divisor+")") + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=" + test.globalX + "\n#DIM USER_Y=0\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 7, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderMaybeFaultBeforeLaterBinaryOperand(t *testing.T) {
	for _, test := range []struct {
		name, globalX, setup, first, divisor string
		fault                                bool
	}{
		{"possible prior failure", "0", "RAND(2)&&++USER_X", "1/USER_X", "USER_Y-1", false},
		{"unknown safe value", "0", "RAND(2)&&++USER_X", "USER_X", "USER_Y-1", true},
		{"definitely succeeds", "1", "0", "1/USER_X", "USER_Y-1", true},
		{"definitely fails", "0", "0", "1/USER_X", "USER_Y", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("SETUP", test.setup) + loaderFunction("MAYBE", test.first+"+ ++USER_Y") + loaderFunction("CHECK", "1/("+test.divisor+")") + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=" + test.globalX + "\n#DIM USER_Y=0\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 7, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderDataTableFlagBeforeRow(t *testing.T) {
	for _, method := range []string{"DT_CELL_GET", "DT_CELL_ISNULL", "DT_CELL_SET"} {
		for _, fault := range []bool{false, true} {
			for _, flag := range []string{"++USER_X", "0 + ++USER_X"} {
				t.Run(fmt.Sprintf("%s/%v/%s", method, fault, flag), func(t *testing.T) {
					row := "1/(USER_X+1)-1"
					if fault {
						row = "1/USER_X"
					}
					args := `"t",` + row + `,"ordinary",` + flag
					if method == "DT_CELL_SET" {
						args = `"t",` + row + `,"ordinary",7,` + flag
					}
					source := loaderFunction("CREATE", `DT_CREATE("t")`) + loaderFunction("COLUMN", `DT_COLUMN_ADD("t","ordinary",4)`) + loaderFunction("ROW", `DT_ROW_ADD("t")`) + loaderFunction("CHECK", method+"("+args+")") + "@MAIN\nRETURN\n"
					result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=-1\n", "main.erb": source})
					if got := hasDefaultErrorAt(result, 10, "division or remainder by zero"); got != fault {
						t.Fatalf("fault = %v, want %v: %#v", got, fault, result.Candidates)
					}
				})
			}
		}
	}
}

func TestLoaderDataTableColumnNameFromConstant(t *testing.T) {
	for _, test := range []struct {
		name, declaration string
		value             int
	}{
		{"existing", `#DIMS CONST USER_COL="id"`, 0},
		{"new", `#DIMS CONST USER_COL="new"`, 1},
		{"mutable", `#DIMS USER_COL="id"`, -1},
	} {
		for offset := range 2 {
			if test.value < 0 && offset == 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := loaderFunction("CREATE", `DT_CREATE("t")`) + loaderFunction("COLUMN", `DT_COLUMN_ADD("t",USER_COL,++USER_Y)`) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_Y=0\n" + test.declaration + "\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 7, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderDataTableRowPreservesColumnShape(t *testing.T) {
	source := loaderFunction("CREATE", `DT_CREATE("t")`) + loaderFunction("ROW", `DT_ROW_ADD("t")`) + loaderFunction("COLUMN", `DT_COLUMN_ADD("t","id",++USER_X)`) + loaderFunction("CHECK", `1/USER_X`) + "@MAIN\nRETURN\n"
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
	if !hasDefaultErrorAt(result, 10, "division or remainder by zero") {
		t.Fatalf("row addition lost known column shape: %#v", result.Candidates)
	}
}

func TestLoaderDataTableColumnFaultStopsLaterEffects(t *testing.T) {
	for _, test := range []struct {
		name, column string
		value        int
	}{
		{"fault before type", `TOSTR(1/USER_X)`, 0},
		{"valid column", `TOSTR(1/(USER_X+1))`, 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				expression := `DT_COLUMN_ADD("t",` + test.column + `,++USER_Y)`
				source := loaderFunction("CREATE", `DT_CREATE("t")`) + loaderFunction("COLUMN", expression) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n#DIM USER_Y=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 7, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderRepeatedExistingColumnPreservesShape(t *testing.T) {
	for _, test := range []struct {
		name, column string
		value        int
	}{
		{"existing", "id", 0},
		{"new", "new", 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := loaderFunction("CREATE", `DT_CREATE("t")`) + loaderFunction("FIRST", `DT_COLUMN_ADD("t","id",++USER_X)`) + loaderFunction("SECOND", `DT_COLUMN_ADD("t","`+test.column+`",++USER_Y)`) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n#DIM USER_Y=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 10, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderNamedReadEvaluation(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		value            int
	}{
		{"dynamic integer name", `GETVAR("USER_A:"+TOSTR(++USER_Y))`, 2},
		{"dynamic string name", `STRLENSU(GETVARS("USER_S:"+TOSTR(++USER_Y)))`, 2},
		{"dynamic numeric metadata name", `GETNUMB("USER_"+TOSTR(++USER_Y),"KEY")`, 2},
		{"integer selector", `GETVAR("USER_A:(++USER_Y)")`, 1},
		{"string selector", `STRLENSU(GETVARS("USER_S:(++USER_Y)"))`, 1},
		{"fixed selector", `GETVAR("USER_A:1")`, 0},
	} {
		for offset := range 3 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
					"global.erh": "#DIM USER_Y=0\n#DIM USER_A,5\n#DIMS USER_S,5\n#DIM USER_1,5\n",
					"main.erb":   loaderFunction("READ", test.expression) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n",
				})
				if got, want := hasDefaultErrorAt(result, 4, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
	for _, expression := range []string{`GETVAR("USER_A:(1/USER_Y)")`, `STRLENSU(GETVARS("USER_S:(1/USER_Y)"))`} {
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
			"global.erh": "#DIM USER_Y=0\n#DIM USER_A,5\n#DIMS USER_S,5\n",
			"main.erb":   loaderFunction("READ", expression) + "@MAIN\nRETURN\n",
		})
		if !hasDefaultErrorAt(result, 1, "division or remainder by zero") {
			t.Fatalf("selector fault missing for %s: %#v", expression, result.Candidates)
		}
	}
	for _, expression := range []string{`GETVAR("USER_MISSING:(1/USER_Y)")`, `GETVAR("USER_A:(1/USER_Y):0")`} {
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
			"global.erh": "#DIM USER_Y=0\n#DIM USER_A,5\n",
			"main.erb":   loaderFunction("READ", expression) + "@MAIN\nRETURN\n",
		})
		if hasDefaultErrorAt(result, 1, "division or remainder by zero") {
			t.Fatalf("invalid target evaluated selector for %s: %#v", expression, result.Candidates)
		}
	}
}

func TestLoaderNamedSelectorRespectsFileOrder(t *testing.T) {
	for _, sort := range []string{"YES", "NO"} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", sort, offset), func(t *testing.T) {
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
					"emuera.config": "Sort filenames:" + sort + "\n",
					"global.erh":    "#DIM USER_Y=0\n#DIM USER_A,5\n",
					"a.erb":         loaderFunction("READ", `GETVAR("USER_A:(++USER_Y)")`),
					"b.erb":         loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n",
				})
				got := false
				for _, candidate := range result.Candidates {
					if candidate.Code == "ERA176" && strings.HasSuffix(candidate.At.File, "b.erb") && strings.Contains(candidate.Message, "division or remainder by zero") {
						got = true
					}
				}
				want := sort == "YES" && offset == 1
				if got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderNamedSelectorResourceEffects(t *testing.T) {
	for _, test := range []struct {
		name, setup, expression string
		fault                   bool
	}{
		{"absent", "0", `GETVAR("USER_A:(1)")`, false},
		{"present", `MAP_CREATE("m")`, `GETVAR("USER_A:(1)")`, true},
		{"release", `MAP_CREATE("m")`, `GETVAR("USER_A:(MAP_RELEASE(\"m\"))")`, false},
		{"create", "0", `GETVAR("USER_A:(MAP_CREATE(\"m\"))")`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("SETUP", test.setup) + loaderFunction("READ", test.expression) + loaderFunction("CHECK", `MAP_HAS("m",TOSTR(1/USER_X))`) + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n#DIM USER_A,5\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 7, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderNamedSelectorResourceEffectsWithinExpression(t *testing.T) {
	for _, test := range []struct {
		name, selector string
		fault          bool
	}{
		{"release before lookup", `GETVAR("USER_A:(MAP_RELEASE(\"m\"))")`, false},
		{"present lookup", `GETVAR("USER_A:1")`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			expression := test.selector + `+MAP_HAS("m",TOSTR(1/0))`
			source := loaderFunction("SETUP", `MAP_CREATE("m")`) + loaderFunction("CHECK", expression) + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_A,5\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderResourceBuiltinShadow(t *testing.T) {
	for _, test := range []struct {
		name, declaration string
		fault             bool
	}{
		{"builtin", "", true},
		{"ordinary procedure", "@MAP_CREATE(ARGS)\nRETURN\n", true},
		{"expression method", "@MAP_CREATE(ARGS)\n#FUNCTION\nRETURNF 0\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("CREATE", `MAP_CREATE("m")`) + loaderFunction("CHECK", `MAP_HAS("m",TOSTR(1/USER_X))`) + test.declaration + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderHeaderWarningRetainsSeverity(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeSemanticFiles(t, engine, map[string]string{"main.erb": "@F(ARGS=UNICODE(0))\nRETURN\n@MAIN\nRETURN\n"})
		if hasDefaultError(result, "ERA176") || !hasDefaultError(result, "ERA196") {
			t.Fatalf("%s: warning not preserved: %#v", engine, result.Candidates)
		}
		result = analyzeSemanticFiles(t, engine, map[string]string{"main.erb": "@F(ARGS=UNICODE(65536))\nRETURN\n@MAIN\nRETURN\n"})
		if !hasDefaultError(result, "ERA176") {
			t.Fatalf("%s: invalid unicode accepted: %#v", engine, result.Candidates)
		}
	}
}

func TestLoaderSkippedArgumentsDoNotReportValueDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		warning, fatal   bool
	}{
		{"skipped warning", `ALLSAMES("a","b",UNICODE(0))`, false, false},
		{"evaluated warning", `ALLSAMES("a","a",UNICODE(0))`, true, false},
		{"skipped fatal", `ALLSAMES("a","b",UNICODE(65536))`, false, false},
		{"evaluated fatal", `ALLSAMES("a","a",UNICODE(65536))`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"main.erb": loaderFunction("CHECK", test.expression) + "@MAIN\nRETURN\n"})
			if warning, fatal := hasDefaultError(result, "ERA196"), hasDefaultError(result, "ERA176"); warning != test.warning || fatal != test.fatal {
				t.Fatalf("warning = %v, fatal = %v: %#v", warning, fatal, result.Candidates)
			}
		})
	}
}

func TestLoaderDefaultRespectsEarlierRuntimeFault(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		fault            bool
	}{
		{"invalid regex first", `STRCOUNT("x","[")+1/0`, false},
		{"division first", `1/0+STRCOUNT("x","[")`, true},
		{"valid regex", `STRCOUNT("x",".")+1/0`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"main.erb": loaderFunction("CHECK", test.expression) + "@MAIN\nRETURN\n"})
			if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderMetadataKeyStringRepetition(t *testing.T) {
	for _, key := range []string{`"K"*2`, `2*"K"`, `"K"+"K"`, `TOSTR(1,"D2")`, `TOSTR(1)`} {
		t.Run(key, func(t *testing.T) {
			source := "@FIRST(ARG=GETNUM(ITEMPRICE," + key + ",++USER_X))\n#FUNCTION\nRETURNF ARG\n" + loaderFunction("CHECK", "1/(USER_X-1)") + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
			if !hasDefaultErrorAt(result, 4, "division or remainder by zero") {
				t.Fatalf("valid key lost construction effect: %#v", result.Candidates)
			}
		})
	}
}

func TestRejectedHeaderReplaysOnlyConstructionEffects(t *testing.T) {
	for _, test := range []struct {
		name, first string
		value       int
	}{
		{"direct increment", `ARG=++USER_X`, 0},
		{"direct nonfoldable", `ARG=ALLSAMES(0,1,++USER_X)`, 0},
		{"direct replace", `ARGS=REPLACE("a","b",TOSTR(++USER_X))`, 0},
		{"invalid mixed addition", `ARGS=REPLACE("x"+1,"b","x",++USER_X)`, 0},
		{"invalid string multiplication", `ARGS=REPLACE("x"*"y","b","x",++USER_X)`, 0},
		{"nested metadata restructure", `ARG=ALLSAMES(GETNUM(ITEMPRICE,"KEY",++USER_X),1)`, 1},
		{"replace mode restructure", `ARGS=REPLACE("a","b","x",++USER_X)`, 1},
		{"valid metadata restructure", `ARG=GETNUM(ITEMPRICE,"KEY",++USER_X)`, 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := "@FIRST(" + test.first + ")\n#FUNCTION\nRETURNF 0\n" + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 4, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestRejectedSubnameAndDefaultStopBeforeRuntimeEffects(t *testing.T) {
	for offset := range 2 {
		source := fmt.Sprintf("@FIRST[++USER_X]\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-%d)))\n#FUNCTION\nRETURNF 0\n@MAIN\nRETURN\n", offset)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if !hasDefaultErrorAt(result, 1, "subname") || hasDefaultErrorAt(result, 3, "division or remainder by zero") != (offset == 0) {
			t.Fatalf("offset %d: %#v", offset, result.Candidates)
		}
	}
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_X=0\n",
		"main.erb":   "@FIRST(ARG=++USER_X,ARG:1=GETNUM(ITEMPRICE,\"KEY\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "argument 1") || hasDefaultErrorAt(result, 1, "argument 2") {
		t.Fatalf("later default evaluated after rejection: %#v", result.Candidates)
	}
}

func TestHeaderShapeValidationPrecedesDefaultEffects(t *testing.T) {
	for _, test := range []struct {
		name, later string
		value       int
	}{
		{"invalid arity", `ABS()`, 0},
		{"invalid type", `ABS("x")`, 0},
		{"valid method", `ABS(1)`, 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := "@FIRST(ARG=GETNUM(ITEMPRICE,\"KEY\",++USER_X),ARG:1=" + test.later + ")\nRETURN\n" + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 3, "division or remainder by zero"), offset == test.value; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestSubnameRejectionPrecedesArgumentReduction(t *testing.T) {
	for _, test := range []struct {
		name, header string
		value        int
	}{
		{"invalid later argument", `@FIRST[GETNUM(ITEMPRICE,"KEY",++USER_X)](ARG=ABS())`, 0},
		{"invalid later subname", `@FIRST[GETNUM(ITEMPRICE,"KEY",++USER_X),ABS()]`, 0},
		{"valid subnames", `@FIRST[GETNUM(ITEMPRICE,"KEY",++USER_X),ABS(1)]`, 0},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := test.header + "\nRETURN\n" + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 3, "division or remainder by zero"), offset == test.value; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderNamedSelectorIntegerOverflow(t *testing.T) {
	for _, op := range []string{"/", "%"} {
		for _, tc := range []struct {
			name, numerator, denominator, reason string
		}{
			{"overflow", "USER_MIN", "-1", "integer division or remainder overflow"},
			{"zero", "USER_MIN", "0", "division or remainder by zero"},
			{"safe", "0", "-1", ""},
		} {
			for _, named := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/named=%t", op, tc.name, named), func(t *testing.T) {
					expression := fmt.Sprintf("%s%s(%s)", tc.numerator, op, tc.denominator)
					if named {
						expression = fmt.Sprintf(`GETVAR("USER_A:(%s)")`, expression)
					}
					result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
						"global.erh": "#DIM USER_A,5\n#DIM USER_MIN=-9223372036854775807-1\n",
						"main.erb":   loaderFunction("READ", expression) + "@MAIN\nRETURN\n",
					})
					if tc.reason != "" && !hasDefaultErrorAt(result, 1, tc.reason) {
						t.Fatalf("missing %q: %#v", tc.reason, result.Candidates)
					}
					if tc.reason == "" && (hasDefaultErrorAt(result, 1, "division or remainder by zero") || hasDefaultErrorAt(result, 1, "integer division or remainder overflow")) {
						t.Fatalf("unexpected fault: %#v", result.Candidates)
					}
				})
			}
		}
	}
}
