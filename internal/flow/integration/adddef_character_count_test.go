package integration

import (
	"path/filepath"
	"strconv"
	"testing"
)

func TestAddDefCharaPublishesAuthenticatedExactCount(t *testing.T) {
	for _, test := range []struct {
		name     string
		gameBase string
		want     int
	}{
		{"default-disabled", "最初からいるキャラ,0\n", 1},
		{"default-enabled", "最初からいるキャラ,2\n", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustMkdirAll(t, filepath.Join(dir, "CSV"), 0o700)
			mustWriteFile(t, filepath.Join(dir, "CSV", "GameBase.csv"), []byte("\ufeff"+test.gameBase), 0o600)
			source := "@SYSTEM_TITLE\nDELALLCHARA\nADDDEFCHARA\nIF CHARANUM != " + strconv.Itoa(test.want) + "\nENDIF\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA200", 4) {
				t.Fatalf("missing authenticated ADDDEFCHARA condition: %#v", result.Diagnostics)
			}
		})
	}
}

func TestAddDefCharaKeepsUncertifiedCountsSilent(t *testing.T) {
	for _, test := range []struct {
		name     string
		gameBase string
		source   string
		want     bool
	}{
		{"missing-gamebase", "", "@SYSTEM_TITLE\nDELALLCHARA\nADDDEFCHARA\nIF CHARANUM == 1\nENDIF\n", false},
		{"invalid-gamebase", "最初からいるキャラ,no\n", "@SYSTEM_TITLE\nDELALLCHARA\nADDDEFCHARA\nIF CHARANUM == 1\nENDIF\n", true},
		{"wrong-context", "最初からいるキャラ,0\n", "@EVENTFIRST\nDELALLCHARA\nADDDEFCHARA\nIF CHARANUM == 1\nENDIF\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.gameBase != "" {
				mustMkdirAll(t, filepath.Join(dir, "CSV"), 0o700)
				mustWriteFile(t, filepath.Join(dir, "CSV", "GameBase.csv"), []byte("\ufeff"+test.gameBase), 0o600)
			}
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o600)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA200", 4) != test.want {
				t.Fatalf("ADDDEFCHARA certification = %v; diagnostics: %#v", test.want, result.Diagnostics)
			}
		})
	}
}
