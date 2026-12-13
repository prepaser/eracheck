package integration

import "testing"

func TestMetadataMethodContractsAllowReferenceOverloads(t *testing.T) {
	for name, expression := range map[string]string{
		"map-getkeys":          `STRLENS(MAP_GETKEYS("m"))`,
		"datatable-remove":     `DT_ROW_REMOVE("t", 0)`,
		"clear":                `GCLEAR(0, 0)`,
		"sprite":               `GDRAWSPRITE(0, "missing")`,
		"sprite-create":        `SPRITECREATE("missing", 0)`,
		"row-add":              `DT_ROW_ADD("t")`,
		"row-add-array":        `DT_ROW_ADD("t", USER_NAMES:0, USER_VALUES:0, 0)`,
		"row-add-string-array": `DT_ROW_ADD("t", USER_NAMES:0, USER_NAMES:0, 0)`,
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIMS USER_NAMES, 2 = \"col\", \"other\"\n#DIM USER_VALUES, 2 = 0, 0\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("valid method overload rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataMethodContractsRejectWrongOverloads(t *testing.T) {
	for name, expression := range map[string]string{
		"map-getkeys":  `MAP_GETKEYS("m", "bad")`,
		"row-add-pair": `DT_ROW_ADD("t", 1, 2)`,
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if !hasDefaultError(result, "ERA176") {
				t.Fatalf("invalid method overload accepted: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataReferenceOnlyArraySelectorsAreNotEvaluated(t *testing.T) {
	for name, expression := range map[string]string{
		"map-getkeys":      `STRLENS(MAP_GETKEYS("m", USER_TEXT:(1/0), 1))`,
		"datatable-remove": `DT_ROW_REMOVE("t", USER_ARRAY:(1/0), 1)`,
		"datatable-xml":    `STRLENS(DT_TOXML("t", USER_TEXT:(1/0)))`,
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIMS USER_TEXT, 2 = \"a\", \"b\"\n#DIM USER_ARRAY, 2 = 0, 0\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("reference-only selector was evaluated: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataRuntimeFaultPreservesNestedShortCircuit(t *testing.T) {
	for name, expression := range map[string]string{
		"skipped":  "1 + (0 && (1/0))",
		"selected": "1 + (1 && (1/0))",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if name == "skipped" && hasDefaultError(result, "ERA176") {
				t.Fatalf("skipped metadata branch rejected: %#v", result.Candidates)
			}
			if name == "selected" && !hasDefaultError(result, "ERA176") {
				t.Fatalf("selected metadata fault was missed: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataFaultStopsBeforeInvalidMethodInputs(t *testing.T) {
	for name, initializer := range map[string]string{
		"regex":                `STRCOUNT(TOSTR(1/0), "(")`,
		"convert":              `STRLENS(CONVERT(1/0, 3))`,
		"convert-expression":   `STRLENS(CONVERT(1/0, 1+2))`,
		"convert-unknown-base": `STRLENS(CONVERT(1/0, RAND(2)))`,
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"main.erb": "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + initializer + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasDefaultErrorAt(result, 1, "division or remainder by zero") {
				t.Fatalf("unreachable method input fault reported: %#v", result.Candidates)
			}
			if name == "convert-unknown-base" {
				return
			}
			method := `invalid "CONVERT" call`
			if name == "regex" {
				method = `invalid "STRCOUNT" call`
			}
			if !hasDefaultErrorAt(result, 1, method) {
				t.Fatalf("method fault was missed: %#v", result.Candidates)
			}
		})
	}
}

func TestEagerMethodFaultStillChecksItsEvaluatedInput(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"main.erb": "@F(ARG=STRCOUNT(TOSTR(1/0),\"(\"))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("eager method input fault was missed: %#v", result.Candidates)
	}
}

func TestDeclarationFaultStopsBeforeInvalidMethodInput(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_N = GETNUM(ITEMPRICE,\"KEY\",STRCOUNT(TOSTR(1/0),\"(\"))\n",
		"main.erb":   "@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA170") {
		t.Fatalf("unreachable declaration input fault reported: %#v", result.Candidates)
	}
}

func TestPostfixDenominatorFaultIsDetectedBeforeSiblingMutation(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_Y = 0\n",
		"main.erb":   "@F1(ARG=GETNUM(ITEMPRICE,\"KEY\",(2/USER_Y++) + ++USER_Y))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(USER_Y-2)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	var errors int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA176" {
			errors++
		}
	}
	if errors != 1 || !hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("postfix denominator fault count = %d, candidates=%#v", errors, result.Candidates)
	}
}

func TestMetadataPriorMutationsDoNotPoisonFollowingDenominator(t *testing.T) {
	for name, expression := range map[string]string{
		"nested-method": `++USER_Y + STRCOUNT(TOSTR(2/USER_Y++), ".")`,
		"named-write":   `SETVAR("USER_Y", 1) + (2/USER_Y++)`,
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_Y = 0\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("prior mutation poisoned denominator: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataBuiltinArgumentOrderPrecedesArraySelector(t *testing.T) {
	valid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_Y = 0\n#DIM USER_ARRAY, 3 = 0, 0, 0\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",SUMARRAY(USER_ARRAY:(1/USER_Y),++USER_Y)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(valid, "ERA176") {
		t.Fatalf("ordered builtin arguments rejected: %#v", valid.Candidates)
	}
	invalid := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_Y = 0\n#DIM USER_ARRAY, 3 = 0, 0, 0\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",SUMARRAY(USER_ARRAY:(1/USER_Y),0)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(invalid, "ERA176") {
		t.Fatalf("ordered builtin selector fault missed: %#v", invalid.Candidates)
	}
}
