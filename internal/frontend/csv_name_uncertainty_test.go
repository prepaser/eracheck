package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCSVNameTableSourceUncertainty(t *testing.T) {
	for _, mode := range []string{"unreadable", "collision", "absent"} {
		t.Run(mode, func(t *testing.T) {
			root := csvFixture(t, map[string]string{"Flag.csv": "0,OTHER\n"})
			dir := filepath.Join(root, "CSV")
			switch mode {
			case "unreadable":
				if err := os.Symlink("missing", filepath.Join(dir, "Item.csv")); err != nil {
					t.Skip(err)
				}
			case "collision":
				writeFrontendFile(t, filepath.Join(dir, "Item.csv"), "0,KEY\n")
				writeFrontendFile(t, filepath.Join(dir, "ITEM.csv"), "1,KEY\n")
				a, err := os.Stat(filepath.Join(dir, "Item.csv"))
				if err != nil {
					t.Fatal(err)
				}
				b, err := os.Stat(filepath.Join(dir, "ITEM.csv"))
				if err != nil {
					t.Fatal(err)
				}
				if os.SameFile(a, b) {
					t.Skip("case-insensitive filesystem")
				}
			}
			tables := LoadCSVNameTables(root, nil, nil, "emuera-em")
			item, exists := tables.TableWithSuffix("ITEM", 0, false)
			if exists != (mode != "absent") || exists && (!item.Ambiguous || !item.SourceAmbiguous) {
				t.Fatalf("ITEM table = %#v, exists=%v", item, exists)
			}
			flag, exists := tables.TableWithSuffix("FLAG", 0, false)
			if !exists || flag.Ambiguous || flag.SourceAmbiguous {
				t.Fatalf("unrelated FLAG table = %#v", flag)
			}
		})
	}
}
