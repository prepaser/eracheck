package integration

import "testing"

func TestMetadataIndexAcceptsInitializedStringArguments(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"scalar": {
			"global.erh": "#DIMS CONST USER_TEXT = \"a\"\n#DIM USER_ARRAY, 2 = 1, 1\n",
			"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(STRLENS(USER_TEXT)-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		},
		"array": {
			"global.erh": "#DIMS USER_TEXT, 2 = \"a\", \"b\"\n#DIM USER_ARRAY, 2 = 1, 1\n",
			"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:(STRLENS(USER_TEXT:0)-1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", files)
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("initialized string argument rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataIndexAcceptsInitializedSystemArrayWithInexactIndex(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_INDEX = LOG(2)\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",RESULT:(USER_INDEX % 1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if hasDefaultError(result, "ERA176") {
		t.Fatalf("system array index rejected: %#v", result.Candidates)
	}
}

func TestMetadataIndexStillRejectsDirectStringIndex(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT = \"a\"\n#DIM USER_ARRAY, 2 = 1, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",USER_ARRAY:USER_TEXT))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(result, "ERA176") {
		t.Fatalf("direct string index accepted: %#v", result.Candidates)
	}
}

func TestMetadataIndexAcceptsMutableStringMethodOperands(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"scalar": {
			"global.erh": "#DIMS USER_TEXT = \"a\"\n",
			"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",STRLENS(USER_TEXT)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		},
		"array-element": {
			"global.erh": "#DIMS USER_TEXT, 2 = \"a\", \"b\"\n",
			"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",STRLENS(USER_TEXT:0)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", files)
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("mutable string method operand rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataIndexSkipsUnselectedBranches(t *testing.T) {
	for name, expression := range map[string]string{
		"conditional":   "1 ? 0 # USER_ARRAY:2",
		"short-circuit": "0 && USER_ARRAY:2",
	} {
		t.Run(name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_ARRAY, 2 = 0, 1\n",
				"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
			})
			if hasDefaultError(result, "ERA176") {
				t.Fatalf("unselected metadata branch rejected: %#v", result.Candidates)
			}
		})
	}
}

func TestMetadataIndexRejectsSelectedOutOfRangeBranch(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_ARRAY, 2 = 0, 1\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",1 ? USER_ARRAY:2 # 0))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(result, "ERA176") {
		t.Fatalf("selected out-of-range metadata branch accepted: %#v", result.Candidates)
	}
}

func TestMetadataReferenceSelectorsUseArrayIdentity(t *testing.T) {
	for name, expression := range map[string]string{
		"xml-get": `XML_GET("<root/>", "/root", USER_TEXT:(++USER_X), 0)`,
		"replace": `STRCOUNT(REPLACE("x", "x", USER_TEXT:(++USER_X), 1), ".")`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, control := range []struct {
				divisor string
				fault   bool
			}{{"USER_X-1", false}, {"USER_X", true}} {
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
					"global.erh": "#DIM USER_X = 0\n#DIMS USER_TEXT, 2 = \"a\", \"b\"\n",
					"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + expression + "))\n#FUNCTION\nRETURNF ARG\n@F2(ARG=GETNUM(ITEMPRICE,\"KEY\",1/(" + control.divisor + ")))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
				})
				if hasDefaultErrorAt(result, 1, "") || hasDefaultErrorAt(result, 4, "division or remainder by zero") != control.fault {
					t.Fatalf("reference-only selector with %s: %#v", control.divisor, result.Candidates)
				}
			}
		})
	}
}

func TestMetadataReferenceRejectsConstReplaceArray(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIMS CONST USER_TEXT, 2 = \"a\", \"b\"\n",
		"main.erb":   "@F(ARG=GETNUM(ITEMPRICE,\"KEY\",REPLACE(\"x\",\"x\",USER_TEXT,1)))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n",
	})
	if !hasDefaultError(result, "ERA176") {
		t.Fatalf("const REPLACE array accepted: %#v", result.Candidates)
	}
}
