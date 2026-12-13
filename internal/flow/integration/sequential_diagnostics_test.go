package integration

import (
	"github.com/prepaser/eracheck/internal/model"
	"path/filepath"
	"testing"
)

func TestSequentialOperandDiagnostics(t *testing.T) {
	tests := []struct {
		name, source string
		code         string
		want         bool
	}{
		{
			name:   "prefix increment makes later divisor safe",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 0\nPRINTV ++USER_X, 1 / USER_X\nRETURN\n",
			code:   "ERA146",
			want:   false,
		},
		{
			name:   "postfix decrement makes later divisor unsafe",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 1\nPRINTV USER_X--, 1 / USER_X\nRETURN\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "prefix increment reaches array selector",
			source: "@MAIN\n#DIM USER_I\n#DIM USER_A, 1\nUSER_I = 0\nPRINTV ++USER_I, USER_A:USER_I\nRETURN\n",
			code:   "ERA138",
			want:   true,
		},
		{
			name:   "formatted return evaluates divisor",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 0\nRETURNFORM {1 / USER_X}\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "varset evaluates end before start",
			source: "@MAIN\n#DIM USER_X\n#DIM USER_A, 1\nUSER_X = 0\nVARSET USER_A, 1 / USER_X, ++USER_X, 0\nRETURN\n",
			code:   "ERA146",
			want:   false,
		},
		{
			name:   "varset reports zero after end decrement",
			source: "@MAIN\n#DIM USER_X\n#DIM USER_A, 1\nUSER_X = 1\nVARSET USER_A, 1 / USER_X, USER_X--, 0\nRETURN\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "prefix decrement inside divisor",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 1\nPRINTV 1 / (--USER_X)\nRETURN\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "selected conditional decrement inside divisor",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 1\nPRINTV 1 / (1 ? --USER_X # 1)\nRETURN\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "nested named setter reaches later divisor",
			source: "@MAIN\n#DIM USER_X\nUSER_X = 1\nPRINTV ABS(VARSETEX(\"USER_X\", 0)), 1 / USER_X\nRETURN\n",
			code:   "ERA146",
			want:   true,
		},
		{
			name:   "array shift gate uses target mutation",
			source: "@MAIN\n#DIM USER_A, 2\n#DIM USER_SHIFT\n#DIM USER_N\nUSER_SHIFT = 1\nUSER_N = 0\nARRAYSHIFT USER_A:VARSETEX(\"USER_SHIFT\", 0), USER_SHIFT, 1 / USER_N, 0, 1\nRETURN\n",
			code:   "ERA146",
			want:   false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o600)
			config := model.Config{}
			if test.name == "nested named setter reaches later divisor" {
				config.Engine = "emuera-em"
			}
			result, err := AnalyzeWithOptions(root, config)
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA138", "ERA146", "ERA164")
			got := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == test.code {
					got = true
					break
				}
			}
			if got != test.want {
				t.Fatalf("%s = %v, want %v: %#v", test.code, got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestCommonNamedSetterDoesNotCertifyEMOnlyCall(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X=1\nPRINTV ABS(VARSETEX(\"USER_X\",0)),1/USER_X\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "common", AnalysisLevel: "full"})
	if hasAnyDiagnostic(result, "ERA146") {
		t.Fatalf("EM-only named setter certified under common profile: %+v", result.Diagnostics)
	}
}
