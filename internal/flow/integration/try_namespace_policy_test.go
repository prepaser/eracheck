package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestExactTryCatchDoesNotHideReachableSource(t *testing.T) {
	for _, test := range []struct {
		name, config, source string
		line                 int
	}{
		{"function", "\ufeff関数・属性については大文字小文字を無視しない:YES\n", "@MAIN\nTRYCCALL foo\nPRINTL success\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n@foo\nRETURN\n", 3},
		{"label", "\ufeff大文字小文字の違いを無視する:NO\n", "@MAIN\nTRYCGOTO FOO\nCATCH\nPRINTL fallback\nENDCATCH\nRETURN\n$foo\nRETURN\n", 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(test.config), 0o600)
			mustWriteFile(t, filepath.Join(root, "main.ERB"), []byte(test.source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == test.line {
					t.Fatalf("reachable TRY source reported dead: %v", diagnostic)
				}
			}
		})
	}
}
