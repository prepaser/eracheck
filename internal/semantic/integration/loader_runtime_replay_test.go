package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoaderRuntimeArgumentReplay(t *testing.T) {
	for _, test := range []struct {
		name, engine, setup, expression string
		value                           int
	}{
		{"load-em", "emuera-em", "", `STRLENS(LOADTEXT(++USER_Y,1/USER_Y))`, 0},
		{"save-em", "emuera-em", "", `SAVETEXT("",-(1/USER_Y),++USER_Y)`, 1},
		{"enum-root", "emuera-em", "", `ENUMFILES("C:\\",TOSTR(++USER_Y))`, 0},
		{"enum-empty", "emuera-em", "", `ENUMFILES("",TOSTR(++USER_Y))`, 1},
		{"enum-unknown", "emuera-em", "", `ENUMFILES("other",TOSTR(++USER_Y))`, -1},
		{"column-invalid", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",0,++USER_Y)`, 0},
		{"column-valid", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",1,++USER_Y)`, 1},
		{"column-invalid-name", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new","invalid",++USER_Y)`, 0},
		{"column-valid-name", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new","int64",++USER_Y)`, 1},
		{"column-invalid-after-effect", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",++USER_Y-1,++USER_Y)`, 1},
		{"column-valid-after-effect", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",++USER_Y,++USER_Y)`, 2},
		{"column-unknown", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",RAND(6),++USER_Y)`, -1},
		{"caught-effects", "emuera-em", "", `DT_FROMXML("t",TOSTR(1/(++USER_Y-1)),"")+ ++USER_Y`, 2},
		{"uncaught-key", "emuera-em", "", `DT_FROMXML(TOSTR(1/USER_Y),"","")+ ++USER_Y`, 0},
		{"invalid-schema-skips-data", "emuera-em", "", `DT_FROMXML("t","",TOSTR(++USER_Y))+ ++USER_Y`, 1},
		{"uncertain-schema-data", "emuera-em", "", `DT_FROMXML("t","<x/>",TOSTR(++USER_Y))+ ++USER_Y`, -1},
	} {
		for offset := 0; offset <= 2; offset++ {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := ""
				line := 4
				if test.setup != "" {
					source = loaderFunction("SETUP", test.setup)
					line += 3
				}
				source += loaderFunction("MUTATE", test.expression) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, test.engine, map[string]string{"global.erh": "#DIM USER_Y=0\n", "main.erb": source})
				want := test.value == offset
				if got := hasDefaultErrorAt(result, line, "division or remainder by zero"); got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderColumnUnknownPresencePreservesPossibleFailure(t *testing.T) {
	for _, test := range []struct {
		name, columnType string
		fault            bool
	}{
		{"invalid-type", "0", false},
		{"valid-type", "1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("SETUP", `DT_CREATE("t")`) + loaderFunction("MUTATE", `DT_COLUMN_ADD("t",USER_COL,`+test.columnType+`,++USER_Y)+ ++USER_Z`) + loaderFunction("CHECK", `1/(USER_Z-1)`) + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_Y=0\n#DIM USER_Z=0\n#DIMS USER_COL=\"id\"\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 7, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestLoaderCaughtNumericFailures(t *testing.T) {
	for _, test := range []struct {
		name, expression string
	}{
		{"load", `DT_FROMXML("t",LOADTEXT(++USER_Y,ABS(USER_X)),"")`},
		{"save", `DT_FROMXML("t",TOSTR(SAVETEXT("",(++USER_Y*0)-1,ABS(USER_X))),"")`},
		{"getchara", `DT_FROMXML("t",TOSTR(GETCHARA(ABS(USER_X),0)+ ++USER_Y),"")`},
		{"column-add", `DT_FROMXML("t",TOSTR(DT_COLUMN_ADD(TOSTR(ABS(USER_X)),"new",1,0)+ ++USER_Y),"")`},
		{"column-exist", `DT_FROMXML("t",TOSTR(DT_COLUMN_EXIST(TOSTR(ABS(USER_X)),"new")+ ++USER_Y),"")`},
		{"map", `DT_FROMXML("t",TOSTR(MAP_HAS(TOSTR(ABS(USER_X)),"key")+ ++USER_Y),"")`},
		{"format", `DT_FROMXML("t",TOSTR(ABS(USER_X),TOSTR(++USER_Y)),"")`},
		{"enum", `DT_FROMXML("t",TOSTR(ENUMFILES("",TOSTR(ABS(USER_X)),++USER_Y)),"")`},
		{"divide", `DT_FROMXML("t",TOSTR((USER_X/-1)*0+ ++USER_Y),"")`},
		{"remainder", `DT_FROMXML("t",TOSTR((USER_X%-1)*0+ ++USER_Y),"")`},
	} {
		for _, control := range []struct {
			name, initial string
			fault         bool
		}{
			{"failure", "-9223372036854775807-1", false},
			{"success", "-9223372036854775807", true},
			{"possible", "-9223372036854775807-1", false},
		} {
			t.Run(test.name+"/"+control.name, func(t *testing.T) {
				expression := test.expression
				if control.name == "possible" {
					expression = strings.ReplaceAll(expression, "USER_X", "(USER_X+RAND(2))")
				}
				source := loaderFunction("MUTATE", expression) + loaderFunction("CHECK", `1/(USER_Y-1)`) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=" + control.initial + "\n#DIM USER_Y=0\n", "main.erb": source})
				if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != control.fault {
					t.Fatalf("fault = %v, want %v: %#v", got, control.fault, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderCaughtNumericDomains(t *testing.T) {
	for _, test := range []struct{ name, call, failed, safe string }{
		{"sqrt", "SQRT(USER_X)", "-1", "0"},
		{"cbrt", "CBRT(USER_X)", "-1", "0"},
		{"log", "LOG(USER_X)", "0", "1"},
		{"log10", "LOG10(USER_X)", "0", "1"},
		{"getbit", "GETBIT(0,USER_X)", "64", "63"},
		{"power", "POWER(0,USER_X)", "-1", "1"},
	} {
		for _, control := range []struct {
			name, value string
			fault       bool
		}{
			{"failure", test.failed, false}, {"success", test.safe, true},
		} {
			t.Run(test.name+"/"+control.name, func(t *testing.T) {
				source := loaderFunction("MUTATE", `DT_FROMXML("t",LOADTEXT(++USER_Y,`+test.call+`),"")`) + loaderFunction("CHECK", `1/(USER_Y-1)`) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=" + control.value + "\n#DIM USER_Y=0\n", "main.erb": source})
				if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != control.fault {
					t.Fatalf("fault = %v, want %v: %#v", got, control.fault, result.Candidates)
				}
			})
		}
	}
}

func TestLoaderUnprovenCallCompletion(t *testing.T) {
	for _, test := range []struct {
		name, call string
		value      int
	}{
		{"exponent", `EXPONENT(USER_X)`, -1},
		{"config", `GETCONFIG(USER_EMPTY)`, -1},
		{"random", `RAND(2)`, 1},
		{"safe-domain", `SQRT(0)`, 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := loaderFunction("MUTATE", `DT_FROMXML("t",TOSTR(`+test.call+`+ ++USER_Y),"")`) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_Y-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=100\n#DIM USER_Y=0\n#DIMS USER_EMPTY=\"\"\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 4, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}
