package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinOptionalContractsFollowExecutionGuards(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       bool
	}{
		{
			name: "datatable type omission reaches fresh table",
			body: "RESULT = DT_RELEASE(\"db\")\nRESULT = DT_CREATE(\"db\")\nRESULT = DT_COLUMN_ADD(\"db\", \"label\", , 0)\n",
			want: true,
		},
		{
			name: "datatable type omission can return before table validation",
			body: "RESULT = DT_COLUMN_ADD(\"db\", \"label\", , 0)\n",
		},
		{
			name: "datatable trailing omission remains valid",
			body: "RESULT = DT_COLUMN_ADD(\"db\", \"label\")\n",
		},
		{
			name: "datatable cell flag omission reaches present table",
			body: "RESULT = DT_CREATE(\"db\")\nRESULT = DT_CELL_GET(\"db\", 0, \"label\",,)\n",
			want: true,
		},
		{
			name: "datatable cell flag omission can return for missing table",
			body: "RESULT = DT_CELL_GET(\"db\", 0, \"label\",,)\n",
		},
		{
			name: "varsetex selector omission reaches known target",
			body: "#DIM USER_TARGET, 2\nRESULT = VARSETEX(\"USER_TARGET\", 1, , 0, 1)\n",
			want: true,
		},
		{
			name: "varsetex selector omission may fail target lookup",
			body: "RESULT = VARSETEX(\"UNKNOWN_TARGET\", 1, , 0, 1)\n",
		},
		{
			name: "varsetex suffix omission remains valid",
			body: "#DIM USER_TARGET, 2\nRESULT = VARSETEX(\"USER_TARGET\", 1)\n",
		},
		{
			name: "gsetfont reads missing size after graphics creation",
			body: "GCREATE 0, 10, 10\nRESULT = GSETFONT(0, \"Arial\")\n",
			want: true,
		},
		{
			name: "gsetfont can return before size read",
			body: "RESULT = GSETFONT(0, \"Arial\")\n",
		},
		{
			name: "gsetfont invalid graphics creation returns early",
			body: "GCREATE 0, 0, 10\nRESULT = GSETFONT(0, \"Arial\")\n",
		},
		{
			name: "gsetfont explicit size remains valid",
			body: "GCREATE 0, 10, 10\nRESULT = GSETFONT(0, \"Arial\", 12)\n",
		},
		{
			name: "gsetfont style cannot skip size",
			body: "GCREATE 0, 10, 10\nRESULT = GSETFONT(0, \"Arial\", , 1)\n",
			want: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			text := "@MAIN\n#DIM USER_N\n" + strings.ReplaceAll(test.body, "RESULT", "USER_N") + "RETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o600)
			line := 2 + strings.Count(test.body, "\n")
			for _, level := range []string{"light", "medium", "heavy", "full"} {
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				want := test.want
				if (strings.HasPrefix(test.name, "gsetfont ") || strings.HasPrefix(test.name, "datatable cell ")) && level == "light" {
					want = false
				}
				if got := hasDiagnostic(result, "ERA178", line); got != want {
					t.Fatalf("%s: ERA178 = %v, want %v: %+v", level, got, want, result.Diagnostics)
				}
			}
		})
	}
}

func TestGSetFontCommonProfileUsesGraphicsState(t *testing.T) {
	dir := t.TempDir()
	text := "@MAIN\n#DIM USER_N\nGCREATE 0, 10, 10\nUSER_N = GSETFONT(0, \"Arial\")\nRETURN\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o600)
	for _, level := range []string{"light", "medium", "heavy", "full"} {
		result, err := AnalyzeWithOptions(dir, model.Config{Engine: "common", AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		want := level != "light"
		if got := hasDiagnostic(result, "ERA178", 4); got != want {
			t.Fatalf("%s: ERA178 = %v, want %v: %+v", level, got, want, result.Diagnostics)
		}
	}
}
