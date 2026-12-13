package integration

import (
	"fmt"
	"testing"
)

func TestLoaderRuntimeDefaultFrontiers(t *testing.T) {
	for _, test := range []struct {
		name, engine, setup, expression string
		fault                           bool
	}{
		{"fromxml caught schema", "emuera-em", "0", `DT_FROMXML("t",TOSTR(1/USER_X),"")`, false},
		{"fromxml catches method failure", "emuera-em", "0", `DT_FROMXML("t",TOSTR(ABS(__INT_MIN__)),"")`, false},
		{"fromxml key faults", "emuera-em", "0", `DT_FROMXML(TOSTR(1/USER_X),"","")`, true},
		{"fromxml caught data", "emuera-em", "0", `DT_FROMXML("t","<schema/>",TOSTR(1/USER_X))`, false},
		{"load flags before path", "emuera-em", "0", `STRLENS(LOADTEXT(TOSTR(1/USER_X),++USER_X))`, false},
		{"load first flag faults", "emuera-em", "0", `STRLENS(LOADTEXT(TOSTR(++USER_X),1/USER_X))`, true},
		{"load both flags", "emuera-em", "0", `STRLENS(LOADTEXT(TOSTR(1/(USER_X-1)),++USER_X,++USER_X))`, false},
		{"load zero control", "emuera-em", "0", `STRLENS(LOADTEXT(TOSTR(1/USER_X),0))`, true},
		{"save flags before index", "emuera-em", "0", `SAVETEXT("",-(1/USER_X),++USER_X)`, false},
		{"save zero control", "emuera-em", "0", `SAVETEXT("",-(1/USER_X),0)`, true},
		{"rooted enum path", "emuera-em", "0", `ENUMFILES("C:\\",TOSTR(1/USER_X))`, false},
		{"enum directory faults", "emuera-em", "0", `ENUMFILES(TOSTR(1/USER_X),"")`, true},
		{"empty enum path", "emuera-em", "0", `ENUMFILES("",TOSTR(1/USER_X))`, true},
		{"current enum path", "emuera-em", "0", `ENUMFILES(".",TOSTR(1/USER_X))`, true},
		{"unknown enum path", "emuera-em", "0", `ENUMFILES("subdir",TOSTR(1/USER_X))`, false},
		{"invalid column type", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",0,1/USER_X)`, false},
		{"valid column type", "emuera-em", `DT_CREATE("t")`, `DT_COLUMN_ADD("t","new",1,1/USER_X)`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := loaderFunction("SETUP", test.setup) + loaderFunction("CHECK", test.expression) + "@MAIN\nRETURN\n"
			result := analyzeSemanticFiles(t, test.engine, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
			if !test.fault && test.name != "invalid column type" && hasDefaultErrorAt(result, 4, "") {
				t.Fatalf("unexpected default error: %#v", result.Candidates)
			}
		})
	}
}

func TestLoaderConditionalResultPreservesMutations(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		value            int
	}{
		{"caught exception", `DT_FROMXML("t",TOSTR(1/(++USER_X-1)),"")`, 1},
		{"rooted enum skipped", `ENUMFILES("C:\\",TOSTR(++USER_X))`, 0},
		{"empty enum evaluated", `ENUMFILES("",TOSTR(++USER_X))`, 1},
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := loaderFunction("MUTATE", test.expression) + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 4, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestFormalFaultStopsLaterLoaderMutations(t *testing.T) {
	for _, test := range []struct {
		name, parameters string
		value            int
		formalFault      bool
	}{
		{"failing selector", `ARG:(1/0),ARG:0=GETNUM(ITEMPRICE,"",++USER_X)`, 0, true},
		{"failing selector with default", `ARG:(1/0)=GETNUM(ITEMPRICE,"",++USER_X)`, 0, true},
		{"valid selector", `ARG:1,ARG:0=GETNUM(ITEMPRICE,"",++USER_X)`, 1, false},
		{"prior default", `ARG:0=GETNUM(ITEMPRICE,"",++USER_X),ARG:(1/0),ARG:1=GETNUM(ITEMPRICE,"",++USER_X)`, 1, true},
		{"selector mutation before fault", `ARG:GETNUM(ITEMPRICE,"",1/(USER_X++)),ARG:0=GETNUM(ITEMPRICE,"",++USER_X)`, 1, true},
	} {
		for offset := range 3 {
			t.Run(fmt.Sprintf("%s/%d", test.name, offset), func(t *testing.T) {
				source := "@FIRST(" + test.parameters + ")\nRETURN\n" + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got := hasDefaultErrorAt(result, 1, "subscript has division or remainder by zero"); got != test.formalFault {
					t.Fatalf("formal fault = %v, want %v: %#v", got, test.formalFault, result.Candidates)
				}
				if got, want := hasDefaultErrorAt(result, 3, "division or remainder by zero"), test.value == offset; got != want {
					t.Fatalf("later fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestRejectedEventAndSubnameHeadersDoNotMutateLaterDefaults(t *testing.T) {
	for _, header := range []string{
		`@EVENTFIRST(ARG=GETNUM(ITEMPRICE,"",++USER_X))`,
		`@FIRST[GETNUM(ITEMPRICE,"",++USER_X)]`,
	} {
		for offset := range 2 {
			t.Run(fmt.Sprintf("%s/%d", header, offset), func(t *testing.T) {
				source := header + "\nRETURN\n" + loaderFunction("CHECK", fmt.Sprintf("1/(USER_X-%d)", offset)) + "@MAIN\nRETURN\n"
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
				if got, want := hasDefaultErrorAt(result, 3, "division or remainder by zero"), offset == 0; got != want {
					t.Fatalf("later fault = %v, want %v: %#v", got, want, result.Candidates)
				}
			})
		}
	}
}

func TestHeaderConstructionChecksParametersInSourceOrder(t *testing.T) {
	for _, test := range []struct {
		name, header, want, absent string
	}{
		{"type first", `@FIRST(ARG:0=SQRT("x"),ARG:1=++USER_C)`, "invalid arguments", "increment or decrement"},
		{"const first", `@FIRST(ARG:0=++USER_C,ARG:1=SQRT("x"))`, "increment or decrement", "invalid arguments"},
		{"safe first", `@FIRST(ARG:0=SQRT(1),ARG:1=++USER_C)`, "increment or decrement", "invalid arguments"},
		{"same expression type first", `@FIRST(ARG:0=SQRT("x")+ ++USER_C)`, "invalid arguments", "increment or decrement"},
		{"same expression const first", `@FIRST(ARG:0=++USER_C+SQRT("x"))`, "increment or decrement", "invalid arguments"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM CONST USER_C=1\n", "main.erb": test.header + "\nRETURN\n@MAIN\nRETURN\n"})
			if !hasDefaultErrorAt(result, 1, test.want) || hasDefaultErrorAt(result, 1, test.absent) {
				t.Fatalf("unexpected construction result: %#v", result.Candidates)
			}
		})
	}
}

func TestHeaderDefaultsUseBuiltinsBeforeUserFunctions(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"main.erb": "@FIRST(ARG:0=1/ABS(0))\nRETURN\n@ABS(ARG)\n#FUNCTION\nRETURNF 1\n@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("header did not use the builtin ABS: %#v", result.Candidates)
	}
}

func TestFormalFaultStopsLaterExtentChecks(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A,1\n",
		"main.erb":   "@FIRST(ARG:(1/0),USER_A:2)\nRETURN\n@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "argument 1 subscript has division") || hasDefaultErrorAt(result, 1, "argument 2 subscript") {
		t.Fatalf("later formal extent checked after failure: %#v", result.Candidates)
	}
	result = analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A,1\n#DIM USER_X=0\n",
		"main.erb":   "@FIRST(USER_A:2,ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X))\nRETURN\n" + loaderFunction("CHECK", "1/USER_X") + "@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "argument 1 subscript 1 is outside") || !hasDefaultErrorAt(result, 3, "division or remainder by zero") {
		t.Fatalf("extent failure did not stop the later default: %#v", result.Candidates)
	}
}

func TestFormalExtentSelectorMutationOrder(t *testing.T) {
	for _, test := range []struct {
		name, dimensions, selector string
		outOfRange                 bool
	}{
		{"stateful selector", "1", `GETNUM(ITEMPRICE,"KEY",USER_X++)`, false},
		{"later selector effects", "1,1", `2:GETNUM(ITEMPRICE,"KEY",USER_X++)`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"CSV/Item.csv": "0,KEY\n",
				"global.erh":   "#DIM USER_A," + test.dimensions + "\n#DIM USER_X=0\n",
				"main.erb":     "@FIRST(USER_A:" + test.selector + ")\nRETURN\n" + loaderFunction("CHECK", "1/(USER_X-1)") + "@MAIN\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, 1, "subscript 1 is outside"); got != test.outOfRange {
				t.Fatalf("extent fault = %v, want %v: %#v", got, test.outOfRange, result.Candidates)
			}
			if !hasDefaultErrorAt(result, 3, "division or remainder by zero") {
				t.Fatalf("selector mutation was not preserved: %#v", result.Candidates)
			}
		})
	}
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A,1,1\n",
		"main.erb":   "@FIRST(USER_A:2:GETNUM(ITEMPRICE,\"KEY\",1/0))\nRETURN\n@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "subscript has division or remainder by zero") || hasDefaultErrorAt(result, 1, "outside its declared extent") {
		t.Fatalf("later selector failure did not precede the extent check: %#v", result.Candidates)
	}
	result = analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A,1,1\n",
		"main.erb":   "@FIRST(USER_A:2:GETNUM(ITEMPRICE,\"KEY\",RAND(0)))\nRETURN\n@MAIN\nRETURN\n",
	})
	if hasDefaultErrorAt(result, 1, "outside its declared extent") {
		t.Fatalf("runtime failure in a later selector precedes the extent check: %#v", result.Candidates)
	}
	result = analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A,1,1\n",
		"main.erb":   "@FIRST(USER_A:2:ABS(__INT_MIN__))\nRETURN\n@MAIN\nRETURN\n",
	})
	if hasDefaultErrorAt(result, 1, "outside its declared extent") {
		t.Fatalf("constant-fold failure in a later selector precedes the extent check: %#v", result.Candidates)
	}
}
