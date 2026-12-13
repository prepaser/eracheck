package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCharacterTransitionsUseIndependentLineage(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       bool
	}{
		{"unrelated scalar", "CFLAG:0 = 2\nVALUE = 3\nIF CFLAG:0 != 2", true},
		{"other element", "CFLAG:0 = 2\nCFLAG:1 = 3\nIF CFLAG:0 != 2", true},
		{"other talent", "TALENT:76 = 1\nTALENT:77 = 0\nIF TALENT:76 != 1", true},
		{"target changed", "CFLAG:0 = 2\nTARGET = 1\nIF CFLAG:0 != 2", false},
		{"explicit selector", "CFLAG:0:0 = 2\nTARGET = 1\nIF CFLAG:0:0 != 2", true},
		{"implicit write explicit read", "TARGET = 0\nCFLAG:0 = 2\nIF CFLAG:TARGET:0 != 2", true},
		{"explicit write implicit read", "TARGET = 0\nCFLAG:TARGET:0 = 2\nIF CFLAG:0 != 2", true},
		{"implicit write ARG read", "TARGET = 0\nARG = 0\nCFLAG:0 = 2\nIF CFLAG:ARG:0 != 2", true},
		{"implicit write literal read", "TARGET = 0\nCFLAG:0 = 2\nIF CFLAG:0:0 != 2", true},
		{"repeated cross-spelling write", "TARGET = 0\nCFLAG:0 = 2\nCFLAG:TARGET:0 = 3\nIF CFLAG:0 != 3", true},
		{"repeated reverse-spelling write", "TARGET = 0\nCFLAG:TARGET:0 = 2\nCFLAG:0 = 3\nIF CFLAG:TARGET:0 != 3", true},
		{"unknown cross-spelling write", "TARGET = 0\nCFLAG:0 = 2\nCFLAG:TARGET:0 = RAND:2\nIF CFLAG:0 != 2", false},
		{"abstract boundary cross-spelling increment", "TARGET = 0\nCFLAG:0 = 2147483647\nCFLAG:TARGET:0 += 1\nIF CFLAG:0 != 2147483647", false},
		{"ARG changed after write", "TARGET = 0\nARG = 0\nCFLAG:0 = 2\nARG = 1\nIF CFLAG:ARG:0 != 2", false},
		{"fixed selector survives target change", "TARGET = 0\nCFLAG:0 = 2\nTARGET = 1\nIF CFLAG:0:0 != 2", true},
		{"explicit other slot", "CFLAG:0:0 = 2\nCFLAG:1:0 = 3\nIF CFLAG:0:0 != 2", true},
		{"implicit explicit alias", "CFLAG:0 = 2\nCFLAG:1:0 = 3\nIF CFLAG:0 != 2", false},
		{"lifecycle", "CFLAG:0 = 2\nSWAPCHARA 0, 1\nIF CFLAG:0 != 2", false},
		{"branch", "CFLAG:0 = 2\nIF ARG\nVALUE = 3\nELSE\nVALUE = 4\nENDIF\nIF CFLAG:0 != 2", true},
		{"joined writes", "IF ARG\nCFLAG:0 = 2\nELSE\nCFLAG:0 = 2\nENDIF\nIF CFLAG:0 != 2", true},
		{"joined mixed selectors", "TARGET = 0\nIF FLAG:0\nCFLAG:0 = 2\nELSE\nCFLAG:TARGET:0 = 2\nENDIF\nIF CFLAG:TARGET:0 != 2", true},
		{"partial write", "IF ARG\nCFLAG:0 = 2\nENDIF\nIF CFLAG:0 != 2", false},
		{"selector mutation during read", "CFLAG:0 = 2\nIF !SETVAR(\"TARGET\", 1) || CFLAG:0 != 2", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			header := "@MAIN\n#DIM VALUE\n"
			if strings.Contains(test.body, "ARG") {
				header = "@MAIN(ARG)\n#DIM VALUE\n"
			}
			source := header + test.body + "\nPRINTL branch\nENDIF\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			line := 2 + len(strings.Split(test.body, "\n"))
			if got := era200Lines(result)[line]; got != test.want {
				t.Fatalf("got %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCharacterCallPreservationThroughAnalyze(t *testing.T) {
	for _, test := range []struct {
		body string
		want bool
	}{
		{"#DIM AUX\nAUX = 1", true},
		{"RETURN", false},
		{"PRINTL harmless\nRETURN", false},
		{"TARGET = 1\nRETURN", false},
		{"CFLAG:0 = 3\nRETURN", false},
		{"SWAPCHARA 0, 1\nRETURN", false},
		{"CALLFORM %ARGS%\nRETURN", false},
	} {
		dir := t.TempDir()
		source := "@MAIN\nCFLAG:0 = 2\nCALL HELPER\nIF CFLAG:0 != 2\nPRINTL branch\nENDIF\nRETURN\n@HELPER\n" + test.body + "\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := era200Lines(result)[4]; got != test.want {
			t.Fatalf("%s: got %v, want %v: %+v", test.body, got, test.want, result.Diagnostics)
		}
	}
}

func TestCommentedElseKeepsFirstUseCharacterState(t *testing.T) {
	for _, test := range []struct {
		boundary string
		want     bool
	}{
		{"; subsequent uses ELSE", true},
		{"ELSE", false},
		{"CALL UNKNOWN", false},
	} {
		source := "@MAIN(ARG)\nIF CFLAG:376 == 0\nCFLAG:376 = 1\n" + test.boundary +
			"\nIF ARG\nCFLAG:376 = 3\nELSEIF CFLAG:376 < 2 || FLAG:7 == 2\nPRINTL branch\nENDIF\nENDIF\n"
		dir := t.TempDir()
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := era200Lines(result)[7]; got != test.want {
			t.Fatalf("%s: %v != %v: %+v", test.boundary, got, test.want, result.Diagnostics)
		}
	}
}
