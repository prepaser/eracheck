package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableOptionsTrackedLifecycleAndReduction(t *testing.T) {
	for _, test := range []struct {
		name, reduce, setup, column, value, code string
	}{
		{"tracked lifecycle missing column", "NO", "USER_TABLE '= \"d\"\nDT_RELEASE USER_TABLE\nDT_CREATE USER_TABLE", "missing", "1", "ERA178"},
		{"tracked lifecycle wrong type", "NO", "USER_TABLE '= \"d\"\nDT_RELEASE USER_TABLE\nDT_CREATE USER_TABLE", "id", `"x"`, "ERA178"},
		{"tracked lifecycle valid", "NO", "USER_TABLE '= \"d\"\nDT_RELEASE USER_TABLE\nDT_CREATE USER_TABLE", "id", "1", ""},
		{"missing before division", "NO", `DT_RELEASE "d"`, "id", "1/0", "ERA178"},
		{"type before division", "NO", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", "TOSTR(1/0)", "ERA178"},
		{"division before missing", "YES", `DT_RELEASE "d"`, "id", "1/0", "ERA146"},
		{"division before type", "YES", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", "TOSTR(1/0)", "ERA146"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+test.reduce+"\n"), 0o600)
			source := "@MAIN\n#DIMS USER_TABLE\n" + test.setup + "\nDT_COLUMN_OPTIONS \"d\",\"" + test.column + "\",DEFAULT," + test.value + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178" {
					if diagnostic.Code != test.code {
						t.Fatalf("unexpected diagnostic: %+v", result.Diagnostics)
					}
					found = true
				}
			}
			if test.code != "" && !found {
				t.Fatalf("missing %s: %+v", test.code, result.Diagnostics)
			}
		})
	}
}

func TestDataTableOptionsFailures(t *testing.T) {
	for _, test := range []struct {
		name, setup, column, value, message string
		division                            bool
	}{
		{"missing table", `DT_RELEASE "d"`, "id", "0", "missing table", false},
		{"missing table before division", `DT_RELEASE "d"`, "id", "1/USER_Z", "missing table", false},
		{"missing column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "absent", "0", "missing column", false},
		{"missing column before division", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "absent", "1/USER_Z", "missing column", false},
		{"wrong type", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", `"x"`, "wrong type", false},
		{"wrong type before division", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", "TOSTR(1/USER_Z)", "wrong type", false},
		{"numeric default for string column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"s\",5", "s", "0", "wrong type", false},
		{"numeric default for named string column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"s\",\"string\"", "s", "0", "wrong type", false},
		{"numeric default for implicit string column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"s\"", "s", "0", "wrong type", false},
		{"string default for named numeric column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"n\",\"int64\"", "n", `"x"`, "wrong type", false},
		{"string default for string column", "DT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"s\",5", "s", `"x"`, "", false},
		{"unknown table", "", "id", "0", "", false},
		{"valid", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", "0", "", false},
		{"numeric division", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", "1/USER_Z", "", true},
		{"missing table with two defaults", `DT_RELEASE "d"`, "id", `0,DEFAULT,"x"`, "missing table", false},
		{"missing column with two defaults", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "absent", `0,DEFAULT,"x"`, "missing column", false},
		{"second default wrong type", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", `0,DEFAULT,"x"`, "wrong type", false},
		{"first default fails", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", `1/USER_Z,DEFAULT,"x"`, "", true},
		{"two valid defaults", "DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", `0,DEFAULT,1`, "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + test.setup + "\nDT_COLUMN_OPTIONS \"d\",\"" + test.column + "\",DEFAULT," + test.value + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found, division := false, false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, test.message)
				division = division || diagnostic.Code == "ERA146"
			}
			if found != (test.message != "") || division != test.division {
				t.Fatalf("failure=%t division=%t: %+v", found, division, result.Diagnostics)
			}
		})
	}
}

func TestDataTableOptionsTrackedNames(t *testing.T) {
	for _, test := range []struct {
		name, table, column, columnValue, value, message string
		division                                         bool
	}{
		{"tracked missing column", `"d"`, "USER_COL", "missing", "1", "missing column", false},
		{"tracked table", "USER_TABLE", `"missing"`, "id", "1", "missing column", false},
		{"tracked both", "USER_TABLE", "USER_COL", "missing", "1", "missing column", false},
		{"tracked empty", "USER_TABLE", "USER_COL", "", "1", "missing column", false},
		{"literal empty", `"d"`, `""`, "id", "1", "missing column", false},
		{"tracked wrong type", "USER_TABLE", "USER_COL", "id", `"x"`, "wrong type", false},
		{"tracked valid", "USER_TABLE", "USER_COL", "id", "1", "", false},
		{"tracked division", "USER_TABLE", "USER_COL", "id", "1/USER_Z", "", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_COL\n#DIMS USER_TABLE\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nUSER_COL '= \"" + test.columnValue + "\"\nUSER_TABLE '= \"d\"\nDT_COLUMN_OPTIONS " + test.table + "," + test.column + ",DEFAULT," + test.value + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			found, division := false, false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, test.message)
				division = division || diagnostic.Code == "ERA146"
			}
			if found != (test.message != "") || division != test.division {
				t.Fatalf("failure=%t division=%t: %+v", found, division, result.Diagnostics)
			}
		})
	}
}

func TestDataTableOptionsUnknownTrackedColumn(t *testing.T) {
	source := "@MAIN\n#DIMS USER_COL\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nUSER_COL '= \"missing\"\nIF ARG\nUSER_COL '= \"id\"\nENDIF\nDT_COLUMN_OPTIONS \"d\",USER_COL,DEFAULT,1\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "DT_COLUMN_OPTIONS") {
			t.Fatalf("conditional column was treated as certain: %+v", result.Diagnostics)
		}
	}
}

func TestDataTableOptionsTrackedColumnInDuplicateEvent(t *testing.T) {
	source := "@EVENTCOMEND\n#DIMS USER_COL\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nUSER_COL '= \"missing\"\nDT_COLUMN_OPTIONS \"d\",USER_COL,DEFAULT,1\nRETURN\n@EVENTCOMEND\n#DIMS USER_COL\nUSER_COL '= \"id\"\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "missing column") {
			return
		}
	}
	t.Fatalf("missing tracked-column diagnostic: %+v", result.Diagnostics)
}

func TestDataTableOptionsConstructionPrecedesLookup(t *testing.T) {
	for _, options := range []string{"DEFAULT,1/0", "DEFAULT,0,DEFAULT,1/0"} {
		source := "@MAIN\nDT_RELEASE \"d\"\nDT_COLUMN_OPTIONS \"d\",\"id\"," + options + "\nRETURN\n"
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		var division bool
		for _, diagnostic := range result.Diagnostics {
			division = division || diagnostic.Code == "ERA146"
			if diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "missing table") {
				t.Fatalf("runtime lookup reported after construction failure: %+v", result.Diagnostics)
			}
		}
		if !division {
			t.Fatalf("missing construction diagnostic: %+v", result.Diagnostics)
		}
	}
}

func TestDataTableOptionsLookupPrecedesRuntimeFailure(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_COLUMN_OPTIONS \"d\",\"id\",DEFAULT,GETBIT(USER_Z,64)\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	var missing bool
	for _, diagnostic := range result.Diagnostics {
		missing = missing || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "missing table")
		if strings.Contains(diagnostic.Message, "GETBIT") {
			t.Fatalf("later GETBIT failure reported: %+v", result.Diagnostics)
		}
	}
	if !missing {
		t.Fatalf("missing lookup diagnostic: %+v", result.Diagnostics)
	}
}

func TestDataTableOptionsDuplicateEvent(t *testing.T) {
	for _, test := range []struct{ setup, column, value, message string }{
		{`DT_RELEASE "d"`, "id", "0", "missing table"},
		{"DT_RELEASE \"d\"\nDT_CREATE \"d\"", "missing", "0", "missing column"},
		{"DT_RELEASE \"d\"\nDT_CREATE \"d\"", "id", `"x"`, "wrong type"},
	} {
		source := "@EVENTCOMEND\n" + test.setup + "\nDT_COLUMN_OPTIONS \"d\",\"" + test.column + "\",DEFAULT," + test.value + "\nRETURN\n@EVENTCOMEND\nDT_RELEASE \"d\"\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, test.message)
		}
		if !found {
			t.Fatalf("missing %s: %+v", test.message, result.Diagnostics)
		}
	}
}
