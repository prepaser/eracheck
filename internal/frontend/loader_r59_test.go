package frontend

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLazyOrdinalPaths(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "lazyloading.cfg"), "\ufeffhidden/ς\n")
	writeFrontendFile(t, filepath.Join(root, "lazyloading.dat"), "\ufeffTARGET\thidden/Σ/K.erb\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "hidden", "Σ", "K.erb"), "@TARGET\nRETURN\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "hidden", "Σ", "K.erb"), "@OTHER\nRETURN\n")
	manifest := loadLazyManifestWithEngine(root, "emuera-em", model.NameMatchFold)
	if len(manifest.Problems) != 0 {
		t.Fatalf("ordinal path mismatch: %#v", manifest.Problems)
	}
	path := filepath.Join(root, "ERB", "hidden", "Σ", "K.erb")
	if got, ok := manifest.Resolve("TARGET", path, path); !ok || got != model.NormalizeLazyPath("", path) {
		t.Fatalf("provider = %q, %v", got, ok)
	}
	other := filepath.Join(root, "ERB", "hidden", "Σ", "K.erb")
	if _, ok := manifest.Resolve("TARGET", other, other); ok {
		t.Fatal("Kelvin sign was treated as Latin K")
	}
}

func TestRenameFormalEquivalence(t *testing.T) {
	request := Request{}
	request.Runtime.IgnoreCase = model.TriEnabled
	for _, test := range []struct {
		a, b string
		want bool
	}{
		{"@USER_F(ARG)", "@USER_F(arg)", true},
		{"@USER_F(ARG=1)", "@USER_F(arg=1)", true},
		{"@USER_F(ARG=1)", "@USER_F(ARG=(1))", true},
		{"@USER_F(ARG=-1)", "@USER_F(ARG=(-1))", true},
		{`@USER_F(ARGS="x")`, `@USER_F(ARGS=("x"))`, true},
		{"@USER_F(ARG=(1+2)*3)", "@USER_F(ARG=1+2*3)", false},
		{"@USER_F(ARG=1)", "@USER_F(arg=2)", false},
		{"@USER_F(ARG)", "@USER_F(ARGS)", false},
		{"@USER_F(ARG:0)", "@USER_F(arg:1)", false},
		{"@USER_F(ARG:0)", "@USER_F(ARG:(0))", true},
		{"@USER_F(ARG:(1+2))", "@USER_F(ARG:((1+2)))", true},
		{"@USER_F(ARG:1 0)", "@USER_F(ARG:10)", false},
		{"@USER_F(ARG,ARGS)", "@USER_F(args,arg)", false},
	} {
		if got := equivalentRenameHeader(test.a, test.b, request); got != test.want {
			t.Errorf("equivalentRenameHeader(%q, %q) = %v, want %v", test.a, test.b, got, test.want)
		}
	}
	request.Runtime.IgnoreCase = model.TriDisabled
	if equivalentRenameHeader("@USER_F(ARG)", "@USER_F(arg)", request) {
		t.Fatal("case-sensitive formal names were merged")
	}
}
