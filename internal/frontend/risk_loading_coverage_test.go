package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRiskLoadingCollisionDoesNotPublishOptionalFacts(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"_Rename.csv": "1,ONE\n",
		"Flag.csv":    "1,ONE\n",
	})
	if err := os.Mkdir(filepath.Join(root, "csv"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "csv", "_Rename.csv"), []byte("2,TWO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "csv", "Flag.csv"), []byte("2,TWO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if path := renameCSVPath(root); path != "" {
		t.Fatalf("rename collision selected %q", path)
	}
	if tables := LoadCSVNameTables(root, nil, nil); len(tables.Tables) != 1 {
		t.Fatalf("CSV directory collision tables: %#v", tables.Tables)
	} else if table, ok := tables.Table("FLAG", 0); !ok || !table.Ambiguous || len(table.Names) != 0 {
		t.Fatalf("CSV directory collision published facts: %#v", tables.Tables)
	}
}

func TestRiskLoadingInvalidVariableSizeRetainsEarlierFact(t *testing.T) {
	root := csvFixture(t, map[string]string{
		"VariableSize.csv": "FLAG,100\nFLAG,invalid\n",
	})
	issues := 0
	sizes := loadVariableSizes(root, func(_ string, _ int, code, _ string) {
		if code == "ERA140" {
			issues++
		}
	}, "common")
	if dimensions, ok := sizes["FLAG"]; issues != 1 || !ok || len(dimensions) != 1 || dimensions[0] != 100 {
		t.Fatalf("sizes=%#v issues=%d", sizes, issues)
	}
}
