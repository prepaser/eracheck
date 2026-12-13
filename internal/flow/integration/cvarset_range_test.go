package integration

import (
	"path/filepath"
	"testing"
)

func TestCVarSetCharacterRangeRequiresProvenCount(t *testing.T) {
	for _, test := range []struct {
		name, prefix, args string
		want               bool
	}{
		{"unknown", "", "0, 0", false},
		{"empty-start", "DELALLCHARA\n", "0, 0", true},
		{"start-at-count", "DELALLCHARA\nADDVOIDCHARA\n", "1, 1", true},
		{"exclusive-end", "DELALLCHARA\nADDVOIDCHARA\n", "0, 1", false},
		{"end-outside", "DELALLCHARA\nADDVOIDCHARA\n", "0, 2", true},
		{"mutation", "DELALLCHARA\n", "USER_I++, 0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_I\n"+test.prefix+"CVARSET CFLAG, 0, 1, "+test.args+"\nRETURN\n"), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			got := false
			for _, diagnostic := range result.Diagnostics {
				got = got || diagnostic.Code == "ERA156"
			}
			if got != test.want {
				t.Fatalf("ERA156 = %t, want %t: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}
