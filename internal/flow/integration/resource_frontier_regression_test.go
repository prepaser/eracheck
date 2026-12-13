package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestResourceArgumentFrontierWithKnownPresence(t *testing.T) {
	for _, test := range []struct {
		name, create, release, call string
	}{
		{"map has command", `MAP_CREATE "d"`, `MAP_RELEASE "d"`, `MAP_HAS "d",TOSTR(1/USER_Z)`},
		{"map has expression", `MAP_CREATE "d"`, `MAP_RELEASE "d"`, `USER_N=MAP_HAS("d",TOSTR(1/USER_Z))`},
		{"map get expression", `MAP_CREATE "d"`, `MAP_RELEASE "d"`, `USER_S '= MAP_GET("d",TOSTR(1/USER_Z))`},
		{"map remove command", `MAP_CREATE "d"`, `MAP_RELEASE "d"`, `MAP_REMOVE "d",TOSTR(1/USER_Z)`},
		{"map keys flag", `MAP_CREATE "d"`, `MAP_RELEASE "d"`, `MAP_GETKEYS "d",1/USER_Z`},
		{"xml get expression", `XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 1`, `USER_N=XML_GET(1,TOSTR(1/USER_Z))`},
		{"xml get named expression", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `USER_N=XML_GET_BYNAME("d",TOSTR(1/USER_Z))`},
		{"xml set named expression", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `USER_N=XML_SET_BYNAME("d",TOSTR(1/USER_Z),"x")`},
		{"xml add command", `XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 1`, `XML_ADDNODE 1,TOSTR(1/USER_Z),"<x/>"`},
		{"xml add named command", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `XML_ADDNODE_BYNAME "d",TOSTR(1/USER_Z),"<x/>"`},
		{"xml add named expression", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `USER_N=XML_ADDNODE_BYNAME("d",TOSTR(1/USER_Z),"<x/>")`},
		{"xml remove command", `XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 1`, `XML_REMOVENODE 1,TOSTR(1/USER_Z)`},
		{"xml remove expression", `XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 1`, `USER_N=XML_REMOVENODE(1,TOSTR(1/USER_Z))`},
		{"xml remove named command", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `XML_REMOVENODE_BYNAME "d",TOSTR(1/USER_Z)`},
		{"xml remove named expression", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `USER_N=XML_REMOVENODE_BYNAME("d",TOSTR(1/USER_Z))`},
		{"xml remove attribute command", `XML_DOCUMENT 1,"<r/>"`, `XML_RELEASE 1`, `XML_REMOVEATTRIBUTE 1,TOSTR(1/USER_Z)`},
		{"xml remove attribute named expression", `XML_DOCUMENT "d","<r/>"`, `XML_RELEASE "d"`, `USER_N=XML_REMOVEATTRIBUTE_BYNAME("d",TOSTR(1/USER_Z))`},
	} {
		for _, present := range []bool{false, true} {
			t.Run(test.name, func(t *testing.T) {
				create := ""
				if present {
					create = test.create + "\n"
				}
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\n#DIMS USER_S\nUSER_Z=0\n" + test.release + "\n" + create + test.call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				if got := hasAnyDiagnostic(result, "ERA146"); got != present {
					t.Fatalf("presence %t, division %t: %+v", present, got, result.Diagnostics)
				}
			})
		}
	}
}

func TestResourceExistenceSurvivesReadOperations(t *testing.T) {
	for _, operation := range []string{
		`MAP_HAS "d","key"`,
		`MAP_GET "d","key"`,
		`MAP_SIZE "d"`,
		`MAP_EXIST "other"`,
		`MAP_SET "d","key","value"`,
	} {
		t.Run(operation, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nMAP_RELEASE \"d\"\nMAP_CREATE \"d\"\n" + operation + "\nIF MAP_EXIST(\"d\")==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA200", 7) || !hasDiagnostic(result, "ERA146", 8) {
				t.Fatalf("resource existence lost: %+v", result.Diagnostics)
			}
		})
	}
	source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nXML_RELEASE 1\nXML_DOCUMENT 1,\"<r/>\"\nUSER_N=XML_GET(1,\"/r\")\nIF XML_EXIST(1)==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if !hasDiagnostic(result, "ERA200", 8) || !hasDiagnostic(result, "ERA146", 9) {
		t.Fatalf("XML existence lost: %+v", result.Diagnostics)
	}
}

func TestResourceExistenceDoesNotSurviveNestedRelease(t *testing.T) {
	source := "@MAIN\n#DIM USER_N\nMAP_RELEASE \"d\"\nMAP_CREATE \"d\"\nUSER_N=MAP_HAS(\"d\",TOSTR(MAP_RELEASE(\"d\")))\nIF MAP_EXIST(\"d\")==1\nPRINTL present\nENDIF\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 && diagnostic.Message == "condition is provably true from abstract data flow" {
			t.Fatalf("nested release retained map existence: %+v", result.Diagnostics)
		}
	}
}

func TestResourceCommandConstructionPrecedesLookup(t *testing.T) {
	for _, call := range []string{
		`MAP_HAS "missing",TOSTR(1/0)`,
		`MAP_GET "missing",TOSTR(1/0)`,
		`MAP_REMOVE "missing",TOSTR(1/0)`,
		`MAP_GETKEYS "missing",1/0`,
		`XML_GET 1,TOSTR(1/0)`,
		`XML_REMOVENODE 1,TOSTR(1/0)`,
		`DT_COLUMN_ADD "missing","name",0,1/0`,
	} {
		t.Run(call, func(t *testing.T) {
			source := "@MAIN\n" + call + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 2) {
				t.Fatalf("construction division lost: %+v", result.Diagnostics)
			}
		})
	}
}

func TestMapGetKeysEvaluatesFlagButNotOutputSelector(t *testing.T) {
	for _, test := range []struct {
		call string
		want bool
	}{
		{`MAP_GETKEYS "d",USER_A:(1/USER_Z),1`, false},
		{`MAP_GETKEYS "d",USER_A,1/USER_Z`, true},
	} {
		source := "@MAIN\n#DIM USER_Z\n#DIMS USER_A,2\nUSER_Z=0\nMAP_RELEASE \"d\"\nMAP_CREATE \"d\"\n" + test.call + "\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
		if got := hasDiagnostic(result, "ERA146", 7); got != test.want {
			t.Fatalf("%s: division = %t, want %t: %+v", test.call, got, test.want, result.Diagnostics)
		}
	}
}

func TestXMLRemoveSkipsFlagWhenPathHasNoMatches(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nXML_RELEASE 1\nXML_DOCUMENT 1,\"<r/>\"\nXML_REMOVENODE 1,\"/missing\",1/USER_Z\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if hasAnyDiagnostic(result, "ERA146") {
		t.Fatalf("unread XML flag diagnosed: %+v", result.Diagnostics)
	}
}

func TestMapSetReadsValueAfterKeyEffects(t *testing.T) {
	for _, test := range []struct {
		name, initial, key, prefix string
		want                       bool
	}{
		{"decrement", "1", `TOSTR(--USER_Z)`, "", true},
		{"increment", "0", `TOSTR(++USER_Z)`, "", false},
		{"release captured map", "0", `TOSTR(MAP_RELEASE("d"))`, "", true},
		{"nested decrement", "1", `TOSTR(--USER_Z)`, "1+", true},
		{"nested increment", "0", `TOSTR(++USER_Z)`, "1+", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=" + test.initial + "\nMAP_RELEASE \"d\"\nMAP_CREATE \"d\"\nUSER_N=" + test.prefix + "MAP_SET(\"d\"," + test.key + ",TOSTR(1/USER_Z))\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 7); got != test.want {
				t.Fatalf("division = %t, want %t: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
