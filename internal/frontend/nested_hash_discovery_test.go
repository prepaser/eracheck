package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestNestedHashDiscoveryCountsLoads(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "ERB", "#a", "plain", "#b", "#c", "main.erb")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		engine string
		search model.TriState
		count  int
	}{
		{"emuera-em", model.TriEnabled, 3},
		{"common", model.TriEnabled, 3},
		{"emuera-1824", model.TriEnabled, 0},
		{"emuera-em", model.TriDisabled, 0},
	} {
		t.Run(test.engine+string(rune('0'+test.search)), func(t *testing.T) {
			result, err := discoverSourcesResult(root, nil, test.search, model.TriEnabled, test.engine)
			if err != nil {
				t.Fatal(err)
			}
			if got := result.repeatedSources[path]; got != test.count {
				t.Fatalf("load count=%d, want %d", got, test.count)
			}
			if test.count != 0 && len(result.files) != 1 {
				t.Fatalf("discovery duplicated source files: %#v", result.files)
			}
		})
	}
}
