package frontend

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAmbiguousCSVDecodingsRetainCommonFacts(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,600\n; \xb0\xa1\nTFLAG,400\n",
		"Flag.csv":         "0,KNOWN\n1,\xb0\xa1\n2,ALSO\n",
	})
	reader := newCSVSourceReader("common")
	var issues []model.DiagnosticCandidate
	add := func(path string, line int, code, message string) {
		issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
	}
	sizes := loadVariableSizesWithReader(root, add, reader)
	if len(issues) != 0 || len(sizes["FLAG"]) != 1 || sizes["FLAG"][0] != 600 || len(sizes["TFLAG"]) != 1 || sizes["TFLAG"][0] != 400 {
		t.Fatalf("sizes=%v issues=%v", sizes, issues)
	}
	if reader.ambiguousVariableSizes["FLAG"] || reader.ambiguousVariableSizes["TFLAG"] {
		t.Fatalf("unexpected uncertain sizes: %v", reader.ambiguousVariableSizes)
	}
	table, ok := loadCSVNameTablesWithReader(root, sizes, add, reader).Table("FLAG", 0)
	if !ok || table.Ambiguous || !table.SourceAmbiguous {
		t.Fatalf("table=%+v", table)
	}
	if n, ok := table.Lookup("KNOWN"); !ok || n != 0 {
		t.Fatalf("known=%d %t", n, ok)
	}
	if n, ok := table.Lookup("ALSO"); !ok || n != 2 {
		t.Fatalf("also=%d %t", n, ok)
	}
	if _, ok := table.Name(1); ok {
		t.Fatal("different decoded names were published as certain")
	}
	aliases := loadCSVAliasesWithReader(root, sizes, add, reader)
	if aliases["FLAG"]["KNOWN"] != 0 || aliases["FLAG"]["ALSO"] != 2 || len(aliases["FLAG"]) != 2 {
		t.Fatalf("aliases=%v", aliases)
	}
}

func TestAmbiguousVariableSizeRowsDoNotChangeOtherSizes(t *testing.T) {
	root := csvFixture(t, map[string]string{"VariableSize.csv": "FLAG,600\n\xb0\xa1,99\nTFLAG,400\n"})
	reader := newCSVSourceReader("common")
	var issues []string
	sizes := loadVariableSizesWithReader(root, func(_ string, _ int, _, message string) { issues = append(issues, message) }, reader)
	if sizes["FLAG"][0] != 600 || sizes["TFLAG"][0] != 400 || len(issues) != 0 {
		t.Fatalf("sizes=%v issues=%v", sizes, issues)
	}
}

func TestAmbiguousCSVPreservesCommonAliases(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"Flag.csv": "0,BASE\n1,\xb0\xa1\n",
		"Flag.als": "2,ALIAS\n3,\xb0\xa1\n",
	})
	reader := newCSVSourceReader("emuera-em")
	aliases := loadCSVAliasesWithReader(root, map[string][]int{"FLAG": {10}}, nil, reader)
	if aliases["FLAG"]["BASE"] != 0 || aliases["FLAG"]["ALIAS"] != 2 || len(aliases["FLAG"]) != 2 {
		t.Fatalf("aliases=%v", aliases)
	}
}

func TestAmbiguousRenameWithCommonMappings(t *testing.T) {
	root := csvFixture(t, map[string]string{"_Rename.csv": "TARGET,ALIAS\n; \xb0\xa1\n"})
	table := LoadRenameTable(root, nil, "emuera-em")
	if table.Entries["ALIAS"] != "TARGET" || len(table.Entries) != 1 {
		t.Fatalf("table=%+v", table)
	}
}

func TestAmbiguousERDKeepsCommonNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "TABLE.ERD")
	writeFrontendFile(t, path, "0,KNOWN\n1,\xb0\xa1\n2,OTHER\n")
	reader := newCSVSourceReader("emuera-em")
	table, ok := loadNameTableFileWithReader(path, "TABLE", 0, false, 0, nameTableLoadOptions{caseSensitive: true, preserveRaw: true, warnDuplicateIndex: true, warnMalformedRow: true, ambiguousDuplicateName: true}, nil, reader)
	if !ok || !table.CommonDecoded || !table.SourceAmbiguous || table.Ambiguous || table.Names["KNOWN"] != 0 || table.Names["OTHER"] != 2 || len(table.Names) != 2 {
		t.Fatalf("table=%+v", table)
	}
	if _, ok := table.Name(1); ok {
		t.Fatal("different decoded names were published as certain")
	}
}
