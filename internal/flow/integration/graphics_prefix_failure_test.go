package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestGraphicsPrefixStopsAfterSequentialRangeFailure(t *testing.T) {
	cases := []struct {
		name, source string
		line         int
		wantRange    bool
		wantDivision bool
	}{
		{
			name: "button point x",
			source: "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" +
				`USER_N = CBGSETBUTTONSPRITE(0, "asset6", "asset6", 2147483648, ABS(1 / USER_ZERO), 1)` + "\nRETURN\n",
			line:      5,
			wantRange: true,
		},
		{
			name: "button depth after valid point",
			source: "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" +
				`USER_N = CBGSETBUTTONSPRITE(0, "asset6", "asset6", 0, 0, ABS(1 / USER_ZERO))` + "\nRETURN\n",
			line:         5,
			wantDivision: true,
		},
		{
			name: "sprite rectangle x",
			source: "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" +
				"USER_N = SPRITEDISPOSE(\"asset6\")\nUSER_N = SPRITEANIMECREATE(\"asset6\", 1, 1)\nUSER_N = GCREATE(0, 1, 1)\n" +
				`USER_N = SPRITEANIMEADDFRAME("asset6", 0, 2147483648, ABS(1 / USER_ZERO), 1, 1, 0, 0, 1)` + "\nRETURN\n",
			line:      8,
			wantRange: true,
		},
		{
			name: "sprite rectangle width",
			source: "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" +
				"USER_N = SPRITEDISPOSE(\"asset6\")\nUSER_N = SPRITEANIMECREATE(\"asset6\", 1, 1)\nUSER_N = GCREATE(0, 1, 1)\n" +
				`USER_N = SPRITEANIMEADDFRAME("asset6", 0, 0, 0, 0, ABS(1 / USER_ZERO), 0, 0, 1)` + "\nRETURN\n",
			line:      8,
			wantRange: true,
		},
		{
			name: "sprite rectangle height",
			source: "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" +
				"USER_N = SPRITEDISPOSE(\"asset6\")\nUSER_N = SPRITEANIMECREATE(\"asset6\", 1, 1)\nUSER_N = GCREATE(0, 1, 1)\n" +
				`USER_N = SPRITEANIMEADDFRAME("asset6", 0, 0, 0, 1, ABS(1 / USER_ZERO), 0, 0, 1)` + "\nRETURN\n",
			line:         8,
			wantDivision: true,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "medium"})
				if err != nil {
					t.Fatal(err)
				}
				gotRange := hasDiagnostic(result, "ERA178", test.line)
				if gotRange != test.wantRange {
					t.Fatalf("%s: ERA178 = %v, want %v: %+v", engine, gotRange, test.wantRange, result.Diagnostics)
				}
				gotDivision := hasDiagnostic(result, "ERA146", test.line)
				if gotDivision != test.wantDivision {
					t.Fatalf("%s: ERA146 = %v, want %v: %+v", engine, gotDivision, test.wantDivision, result.Diagnostics)
				}
			}
		})
	}
}
