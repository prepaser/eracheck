package frontend

import (
	"reflect"
	"testing"
)

func TestCSVFilenameMatchesBuiltinDispatch(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"DAY.CSV": "0,REAL\n", "DAYNAME.CSV": "0,FAKE\n101,BAD\n",
		"DAYNAME.ALS":  "invalid,ALIAS\n",
		"TIMENAME.CSV": "101,BAD\n", "MONEYNAME.CSV": "101,BAD\n",
		" ITEM.CSV": "1000,BAD\n", "ITEM .CSV": "1000,BAD\n",
		"STRNAME.CSV": "1,STR_KEY\n", "TABLE.CSV": "0,CUSTOM\n",
	})
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		t.Run(engine, func(t *testing.T) {
			var issues []string
			_, aliases, candidates := loadCSVFacts(root, engine)
			for _, candidate := range candidates {
				issues = append(issues, candidate.Code)
			}
			if len(issues) != 0 || aliases["ITEM"] != nil || aliases["STR"]["STR_KEY"] != 1 {
				t.Fatalf("aliases=%v issues=%v", aliases, issues)
			}
			tables := LoadCSVNameTables(root, nil, nil, engine)
			if _, ok := tables.TableWithSuffix("ITEM", 0, false); ok {
				t.Fatal("spaced ITEM filename loaded as a builtin")
			}
			if engine == "emuera-em" {
				if aliases["DAY"]["REAL"] != 0 || len(aliases["DAY"]) != 1 {
					t.Fatalf("DAY aliases=%v", aliases["DAY"])
				}
				day, ok := tables.TableWithSuffix("DAY", 0, false)
				if !ok || day.Indices[0] != "REAL" {
					t.Fatalf("DAY table=%v", day)
				}
			}
		})
	}
	tables := loadERDCSVNameTablesWithReader(root, true, nil, nil, newCSVSourceReader("emuera-em"))
	if table, ok := tables.TableUnqualified("TABLE"); !ok || table.Indices[0] != "CUSTOM" {
		t.Fatalf("custom table=%v, found=%v", table, ok)
	}
}

func TestVariableSizeAbortKeepsIndependentDimensions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         map[string][]int
	}{
		{"name", "FLAGNAME,100\n{\n", map[string][]int{"FLAG": {10000}, "FLAGNAME": {100}}},
		{"main", "FLAG,100\n{\n", map[string][]int{"FLAG": {100}, "FLAGNAME": {10000}}},
		{"both", "FLAG,200\nFLAGNAME,100\n}\n", map[string][]int{"FLAG": {200}, "FLAGNAME": {100}}},
		{"first", "{\nFLAG,100\n", map[string][]int{"FLAG": {10000}, "FLAGNAME": {10000}}},
		{"complete", "FLAGNAME,100\n", map[string][]int{"FLAG": {100}, "FLAGNAME": {100}}},
		{"item", "ITEMPRICE,100\nITEMNAME,200\n{\n", map[string][]int{"ITEMPRICE": {200}, "ITEMNAME": {200}}},
		{"cdflag", "CDFLAGNAME1,200\n{\n", map[string][]int{"CDFLAG": {1, 1}, "CDFLAGNAME1": {200}, "CDFLAGNAME2": {1}}},
		{"source", "SOURCENAME,200\n{\n", map[string][]int{"SOURCE": {100}, "SOURCENAME": {200}}},
		{"forbidden name", "FLAGNAME,-1\n{\n", map[string][]int{"FLAG": {10000}, "FLAGNAME": {0}}},
		{"forbidden main", "FLAG,-1\n{\n", map[string][]int{"FLAG": {0}, "FLAGNAME": {10000}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
				t.Run(engine, func(t *testing.T) {
					root := csvFixture(t, map[string]string{"VariableSize.csv": test.source})
					sizes := loadVariableSizes(root, func(string, int, string, string) {}, engine)
					for name, want := range test.want {
						if !reflect.DeepEqual(sizes[name], want) {
							t.Errorf("%s = %v, want %v", name, sizes[name], want)
						}
					}
				})
			}
		})
	}
}

func TestVariableSizeAbortUsesNameTableSize(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAGNAME,100\n{\n", "FLAG.CSV": "99,IN\n100,OUT\n"})
	_, aliases, candidates := loadCSVFacts(root, "emuera-em")
	if aliases["FLAG"]["IN"] != 99 || len(aliases["FLAG"]) != 1 {
		t.Fatalf("aliases=%v", aliases)
	}
	var outside int
	for _, candidate := range candidates {
		if candidate.Code == "ERA158" {
			outside++
		}
	}
	if outside != 1 {
		t.Fatalf("candidates=%v", candidates)
	}
}

func TestVariableSizeAbortNameTableIgnoresMainSize(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,100\nSTR,100\n{\n", "FLAG.CSV": "100,NAME\n", "STRNAME.CSV": "100,STR_KEY\n"})
	_, aliases, candidates := loadCSVFacts(root, "emuera-em")
	if aliases["FLAG"]["NAME"] != 100 || aliases["STR"]["STR_KEY"] != 100 || len(candidates) != 0 {
		t.Fatalf("aliases=%v candidates=%v", aliases, candidates)
	}
}

func TestCSVFilenameCanonicalReportsBounds(t *testing.T) {
	root := csvFixture(t, map[string]string{"ITEM.CSV": "1000,OUT\n", "DAY.CSV": "101,OUT\n"})
	_, _, candidates := loadCSVFacts(root, "emuera-em")
	var outside int
	for _, candidate := range candidates {
		if candidate.Code == "ERA158" {
			outside++
		}
	}
	if outside != 2 {
		t.Fatalf("candidates=%v", candidates)
	}
}
