package integration

import (
	"path/filepath"
	"strings"
	"testing"
)

func summaryConditionLine(source string) int {
	position := strings.LastIndex(source, "\nIF ")
	if position < 0 {
		return 0
	}
	return strings.Count(source[:position], "\n") + 2
}

func analyzeSummarySlotSource(t *testing.T, source string) Result {
	t.Helper()
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSummaryExactFormalSlotsAndDefaults(t *testing.T) {
	for _, test := range []struct {
		name, header, body, call string
		dead                     bool
	}{
		{name: "distinct slots", header: "@F(ARG:0, ARG:1)", body: "RETURNF ARG:1 - ARG:0", call: "F(1, 3) != 2", dead: true},
		{name: "trailing defaults", header: "@F(ARG:0 = 1, ARG:1 = 3)", body: "RETURNF ARG:1 + ARG:0", call: "F() != 4", dead: true},
		{name: "declared array slots", header: "@F(SLOTS:0, SLOTS:1)", body: "#DIM SLOTS, 2\nRETURNF SLOTS:1 - SLOTS:0", call: "F(1, 3) != 2", dead: true},
		{name: "whitespace around slot", header: "@F(ARG : 0, ARG : 1)", body: "RETURNF ARG:1 - ARG:0", call: "F(1, 3) != 2", dead: true},
		{name: "partial default", header: "@F(ARG:0 = 1, ARG:1 = 3)", body: "RETURNF ARG:1 + ARG:0", call: "F(2) != 5", dead: true},
		{name: "duplicate exact slot", header: "@F(ARG:0, ARG:0)", body: "RETURNF ARG", call: "F(1) != 1", dead: false},
		{name: "dynamic slot", header: "@F(ARG:0, ARG:1)", body: "RETURNF ARG:ARG", call: "F(1, 2) != 2", dead: false},
		{name: "missing other slot", header: "@F(ARG:0, ARG:1)", body: "RETURNF ARG:1", call: "F(7) != 7", dead: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := test.header + "\n#FUNCTION\n" + test.body + "\n@MAIN\nIF " + test.call + "\nPRINTL branch\nENDIF\n"
			result := analyzeSummarySlotSource(t, source)
			if got := summaryHasProvenFalseCondition(result, summaryConditionLine(source)); got != test.dead {
				t.Fatalf("ERA200 at branch = %v, want %v: %+v", got, test.dead, result.Diagnostics)
			}
		})
	}
}

func TestSummaryStringFormalAndDefault(t *testing.T) {
	for _, test := range []struct {
		name, header, body, call string
		dead                     bool
	}{
		{name: "pure string concatenation", header: "@TEXT(ARGS)", body: `RETURNF ARGS + "!"`, call: `TEXT("ok") != "ok!"`, dead: true},
		{name: "string default", header: `@TEXT(ARGS = "ok")`, body: "RETURNF ARGS", call: `TEXT() != "ok"`, dead: true},
		{name: "numeric formal converted to string", header: "@TEXT(ARG)", body: `RETURNF "n=" + TOSTR(ARG)`, call: `TEXT(4) != "n=4"`, dead: true},
		{name: "mixed return", header: "@TEXT(ARGS)", body: "IF ARG\nRETURNF \"ok\"\nELSE\nRETURNF 1\nENDIF", call: `TEXT("ok") != "ok"`, dead: false},
		{name: "implicit return", header: "@TEXT(ARGS)", body: "IF ARG\nRETURNF \"ok\"\nENDIF", call: `TEXT("ok") != "ok"`, dead: false},
		{name: "unknown formal type", header: "@TEXT(VALUE)", body: "RETURNF VALUE", call: `TEXT("ok") != "ok"`, dead: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := test.header + "\n#FUNCTIONS\n" + test.body + "\n@MAIN\nIF " + test.call + "\nPRINTL branch\nENDIF\n"
			result := analyzeSummarySlotSource(t, source)
			if got := summaryHasProvenFalseCondition(result, summaryConditionLine(source)); got != test.dead {
				t.Fatalf("ERA200 at branch = %v, want %v: %+v", got, test.dead, result.Diagnostics)
			}
		})
	}
}
