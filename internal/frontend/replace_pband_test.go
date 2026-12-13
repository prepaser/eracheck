package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestReplacePBANDUsesNativeConfigurationPlane(t *testing.T) {
	for _, test := range []struct {
		name, engine, config, replace string
		value                         int
		known, collision              bool
	}{
		{"missing", "emuera-em", "", "", 4, true, false},
		{"japanese key modern", "emuera-em", "", "PBANDの初期値,7\n", 7, true, false},
		{"japanese key legacy", "emuera-1824", "", "PBANDの初期値,7\n", 7, true, false},
		{"japanese key common", "common", "", "PBANDの初期値,7\n", 7, true, false},
		{"modern negative", "emuera-em", "", "PBANDの初期値,-7\n", -7, true, false},
		{"legacy negative locale", "emuera-1824", "", "PBANDの初期値,-7\n", -7, false, false},
		{"common negative locale", "common", "", "PBANDの初期値,-7\n", -7, false, false},
		{"legacy signed same value", "emuera-1824", "", "PBANDの初期値,+4\n", 4, true, false},
		{"legacy preceding signed number", "emuera-1824", "", "販売アイテム数,-1\nPBANDの初期値,7\n", 7, false, false},
		{"legacy later signed number", "emuera-1824", "", "PBANDの初期値,7\n販売アイテム数,-1\n", 7, true, false},
		{"legacy localized sign", "emuera-1824", "", "PBANDの初期値,\u200e−7\n", 4, false, false},
		{"legacy identifier", "emuera-1824", "", "pbandDef,7\n", 7, true, false},
		{"modern identifier ignored", "emuera-em", "", "pbandDef,7\n", 4, true, false},
		{"english label ignored", "emuera-em", "", "Default PBAND,7\n", 4, true, false},
		{"general config ignored", "emuera-em", "Default PBAND:7\n", "", 4, true, false},
		{"replace disabled", "emuera-em", "Use _Replace.csv file:NO\n", "PBANDの初期値,7\n", 4, true, false},
		{"last value", "emuera-em", "", "PBANDの初期値,7\nPBANDの初期値:8\n", 8, true, false},
		{"invalid earlier number stops load", "emuera-em", "", "販売アイテム数,bad\nPBANDの初期値,7\n", 4, true, false},
		{"dotless earlier number", "emuera-em", "", "RELATıONの初期値,bad\nPBANDの初期値,7\n", 7, false, false},
		{"dotless later number", "emuera-em", "", "PBANDの初期値,7\nRELATıONの初期値,bad\n", 7, true, false},
		{"dotless same default", "emuera-em", "", "RELATıONの初期値,bad\nPBANDの初期値,4\n", 4, true, false},
		{"dotless valid number", "emuera-em", "", "RELATıONの初期値,1\nPBANDの初期値,7\n", 7, true, false},
		{"ambiguous filename", "emuera-em", "", "PBANDの初期値,7\n", 4, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.config != "" {
				if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(test.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.replace != "" {
				if err := os.Mkdir(filepath.Join(root, "CSV"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "CSV", "_Replace.csv"), []byte("\ufeff"+test.replace), 0600); err != nil {
					t.Fatal(err)
				}
				if test.collision {
					if err := os.WriteFile(filepath.Join(root, "CSV", "_REPLACE.csv"), []byte("\ufeff"+test.replace), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			config, err := LoadRuntimeConfig(root, test.engine)
			if err != nil {
				t.Fatal(err)
			}
			if config.DefaultPBAND != test.value || config.DefaultPBANDKnown != test.known {
				t.Fatalf("PBAND = %d, known %t; want %d, %t", config.DefaultPBAND, config.DefaultPBANDKnown, test.value, test.known)
			}
		})
	}
}

func TestReplacePBANDUnknownEnablement(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "CSV", "_Replace.csv")
	for _, test := range []struct {
		source string
		value  int
		known  bool
	}{
		{"PBANDの初期値,7\n", 4, false},
		{"PBANDの初期値,4\n", 4, true},
	} {
		if err := os.WriteFile(path, []byte("\ufeff"+test.source), 0600); err != nil {
			t.Fatal(err)
		}
		value, known := loadReplacePBAND(root, "emuera-em", "emuera-em", model.TriUnknown)
		if value != test.value || known != test.known {
			t.Fatalf("%q: %d, %t", test.source, value, known)
		}
	}
}

func TestReplacePBANDUsesCP932Fallback(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("PBAND\x82\xcc\x8f\x89\x8a\xfa\x92\x6c,7\n")
	if err := os.WriteFile(filepath.Join(root, "CSV", "_Replace.csv"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		config, err := LoadRuntimeConfig(root, engine, "cp932")
		if err != nil {
			t.Fatal(err)
		}
		if config.DefaultPBAND != 7 || !config.DefaultPBANDKnown {
			t.Errorf("%s PBAND = %d, known %t", engine, config.DefaultPBAND, config.DefaultPBANDKnown)
		}
	}
}
