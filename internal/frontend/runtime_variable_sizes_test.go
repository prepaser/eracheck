package frontend

import "testing"

func TestVariableSizeRuntimeMetadataKeepsSnapshotDifferences(t *testing.T) {
	count, available, known := lookupVariableSizeSpec("COUNT", "common")
	if !known || !available {
		t.Fatalf("COUNT metadata unavailable: %#v, %v, %v", count, available, known)
	}
	if _, knownForbid := variableSizeCanForbid(count, "common"); knownForbid {
		t.Fatal("COUNT CanForbid disagreement was invented for common profile")
	}
	modern, available, known := lookupVariableSizeSpec("DAYNAME", "emuera-em")
	if !known || !available || !modern.canForbidEM {
		t.Fatalf("modern DAYNAME metadata = %#v, %v, %v", modern, available, known)
	}
	if _, available, _ := lookupVariableSizeSpec("DAYNAME", "emuera-1824"); available {
		t.Fatal("DAYNAME unexpectedly available in 1824 profile")
	}
	if csvNameAvailable("DAYNAME", "common") || csvNameAvailable("DAYNAME", "emuera-1824") {
		t.Fatal("EM-only name table accepted outside EM profile")
	}
	for _, variable := range []string{"DAY", "TIME", "MONEY"} {
		for _, engine := range []string{"common", "emuera-1824", "emuera-em"} {
			if _, available, known := lookupVariableSizeSpec(variable, engine); !known || !available {
				t.Fatalf("%s integer metadata unavailable in %s", variable, engine)
			}
		}
		if csvNameAvailable(variable, "common") || csvNameAvailable(variable, "emuera-1824") || !csvNameAvailable(variable, "emuera-em") {
			t.Fatalf("%s name table availability = common:%v 1824:%v EM:%v", variable,
				csvNameAvailable(variable, "common"), csvNameAvailable(variable, "emuera-1824"), csvNameAvailable(variable, "emuera-em"))
		}
	}
	legacy, available, known := lookupVariableSizeSpec("STAIN", "emuera-1824")
	if !known || !available {
		t.Fatalf("STAIN metadata unavailable: %#v, %v, %v", legacy, available, known)
	}
	if legacy.canForbid1824 || legacy.canForbidEM {
		t.Fatal("STAIN incorrectly marked CanForbid")
	}
}

func TestEMOnlyCSVNameBasesDoNotLeakIntoOtherProfiles(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"DAY.csv":   "1,DAY_NAME\n",
		"TIME.csv":  "1,TIME_NAME\n",
		"MONEY.csv": "1,MONEY_NAME\n",
	})
	for _, engine := range []string{"common", "emuera-1824"} {
		aliases := loadCSVAliases(root, nil, func(string, int, string, string) {}, engine)
		tables := LoadCSVNameTables(root, nil, nil, engine)
		for _, variable := range []string{"DAY", "TIME", "MONEY"} {
			if _, ok := aliases[variable]; ok {
				t.Fatalf("%s aliases loaded in %s: %#v", variable, engine, aliases[variable])
			}
			if _, ok := tables.TableWithSuffix(variable, 0, false); ok {
				t.Fatalf("%s name table loaded in %s", variable, engine)
			}
		}
	}
	aliases := loadCSVAliases(root, nil, func(string, int, string, string) {}, "emuera-em")
	tables := LoadCSVNameTables(root, nil, nil, "emuera-em")
	for _, variable := range []string{"DAY", "TIME", "MONEY"} {
		if aliases[variable][variable+"_NAME"] != 1 {
			t.Fatalf("%s aliases missing in EM: %#v", variable, aliases[variable])
		}
		if _, ok := tables.TableWithSuffix(variable, 0, false); !ok {
			t.Fatalf("%s name table missing in EM", variable)
		}
	}
}

func TestVariableSizeConflictDiscardsPriorCommonBound(t *testing.T) {
	sizes := map[string][]int{}
	issue := func(string, int, string, string) { t.Fatal("runtime disagreement produced a diagnostic") }
	loadVariableSizeRow(sizes, "VariableSize.csv", 1, "COUNT,300", issue, "common")
	loadVariableSizeRow(sizes, "VariableSize.csv", 2, "COUNT,-1", issue, "common")
	if dimensions, exists := sizes["COUNT"]; !exists || len(dimensions) != 0 {
		t.Fatalf("common COUNT retained a runtime-specific bound: %v", sizes)
	}
}

func TestRenameValidationSkipsUnknownVariableSize(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "COUNT,-1\n",
		"_Rename.csv":      "COUNT:0,ALIAS\n",
	})
	var candidates int
	checkRenameCSVWithReader(root, map[string][]int{"COUNT": nil}, func(string, int, string, string) { candidates++ }, newCSVSourceReader("common"))
	if candidates != 0 {
		t.Fatalf("unknown COUNT size produced %d candidates", candidates)
	}
}
