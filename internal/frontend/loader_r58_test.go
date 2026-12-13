package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLazyProviderPathResolution(t *testing.T) {
	root := t.TempDir()
	erb := filepath.Join(root, "ERB")
	hidden := filepath.Join(erb, "hidden")
	if err := os.MkdirAll(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Σ.erb", "foo.erb", "FOO.ERB"} {
		if err := os.WriteFile(filepath.Join(hidden, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFrontendFile(t, filepath.Join(root, "lazyloading.cfg"), ".\n")
	writeFrontendFile(t, filepath.Join(root, "lazyloading.dat"), "TARGET\thidden/ς.erb\nCOLLIDE\thidden\\.\\foo.erb\n")
	manifest := loadLazyManifestWithEngine(root, "emuera-em", model.NameMatchFold)
	source := filepath.Join(hidden, "Σ.erb")
	if _, ok := manifest.Resolve("TARGET", source, source); !ok {
		t.Fatalf("unicode provider did not resolve: %#v", manifest)
	}
	if _, ok := manifest.Providers["COLLIDE"]; ok || len(manifest.Problems) != 1 {
		t.Fatalf("collision was not reported: %#v", manifest)
	}
}

func TestRenameHeaderEquivalence(t *testing.T) {
	request := Request{}
	for _, test := range []struct {
		a, b string
		want bool
	}{
		{"@USER_F", "@USER_F()", true},
		{"@USER_F", "@USER_F( )", true},
		{"@USER_F", "@USER_F(ARG)", false},
		{"@USER_F", "@USER_G()", false},
	} {
		if got := equivalentRenameHeader(test.a, test.b, request); got != test.want {
			t.Errorf("equivalentRenameHeader(%q, %q) = %v", test.a, test.b, got)
		}
	}
}

func TestRenameCommonEffects(t *testing.T) {
	request := Request{
		renameAmbiguous: true,
		renameAlternatives: []model.RenameTable{
			{Entries: map[string]string{"A": "=1;one", "B": "one"}},
			{Entries: map[string]string{"A": "=1;two", "B": "two"}},
		},
	}
	for _, test := range []struct {
		source, want string
	}{
		{"USER_X[[A]]", "USER_X=1;one"},
		{"PRINTSL \"[[B]]\"", "PRINTSL \"one\""},
		{"USER_X[[B]]", "USER_X[[B]]"},
	} {
		if got := applyRenameSource(request, test.source); got != test.want {
			t.Errorf("applyRenameSource(%q) = %q, want %q", test.source, got, test.want)
		}
	}
}

func TestRenamePredecessor(t *testing.T) {
	request := Request{
		renameAmbiguous: true,
		renameAlternatives: []model.RenameTable{
			{Entries: map[string]string{"A": "+=1"}},
			{Entries: map[string]string{"A": "=1"}},
		},
	}
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{"same", "@MAIN\n#DIM USER_X\nUSER_X=0\nUSER_X[[A]]\nRETURN\n", true},
		{"nonzero", "@MAIN\n#DIM USER_X\nUSER_X=2\nUSER_X[[A]]\nRETURN\n", false},
		{"skipped", "@MAIN\n#DIM USER_X\nSIF 0\nUSER_X=0\nUSER_X[[A]]\nRETURN\n", false},
		{"label", "@MAIN\n#DIM USER_X\nUSER_X=0\n$LABEL\nUSER_X[[A]]\nRETURN\n", false},
		{"conditional", "@MAIN\n#DIM USER_X\n[IF FOO]\nUSER_X=0\n[ENDIF]\nUSER_X[[A]]\nRETURN\n", false},
		{"case", "@MAIN\n#DIM USER_X\nuser_x=0\nUSER_X[[A]]\nRETURN\n", false},
		{"macro", "@MAIN\n#DIM USER_X\n#DEFINE VALUE 0\nUSER_X=0\nUSER_X[[A]]\nRETURN\n", false},
		{"data", "@MAIN\n#DIM USER_X\nPRINTDATA\nUSER_X=0\nUSER_X[[A]]\nENDDATA\nRETURN\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := applyRenamePredecessor(request, test.source, test.source)
			if (got != test.source) != test.want {
				t.Fatalf("recovered = %v, want %v: %q", got != test.source, test.want, got)
			}
		})
	}
	request.renameAlternatives[1].Entries["A"] = "=2"
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\nUSER_X[[A]]\nRETURN\n"
	if got := applyRenamePredecessor(request, source, source); got != source {
		t.Fatalf("different post-state recovered: %q", got)
	}
}

func TestSIFGuardsPrefixMutation(t *testing.T) {
	for _, text := range []string{"++USER_X", "--USER_X"} {
		if !sifGuardedStatement(model.ParseStatementWithPolicy(text, model.DefaultSyntaxPolicy())) {
			t.Errorf("prefix mutation %q rejected", text)
		}
	}
}
