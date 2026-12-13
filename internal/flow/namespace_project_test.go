package flow

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestCaseSensitiveFlowKeepsFunctionVariableAndLabelNamespacesDistinct(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff大文字小文字の違いを無視する:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "global.ERH"), []byte("#DIM USER_V\n#DIMS user_v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source := "@MAIN\nUSER_V = 1\nuser_v = \"x\"\nCALL Foo\nCALL foo\nGOTO L\n$L\nRETURN\n$l\nRETURN\n@Foo\n#FUNCTION\nRETURNF 1\n@foo\n#FUNCTION\nRETURNF 2\n"
	if err := os.WriteFile(filepath.Join(root, "main.ERB"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	settings := loaded.Project.LoaderFacts().Runtime
	if settings.IgnoreCase != model.TriDisabled {
		t.Fatalf("runtime settings = %#v", settings)
	}
	semantics := semantic.Analyze(loaded.Project, model.Config{World: "closed"})
	project, err := analyzeLoadedProject(root, loaded.Project, &semantics, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := project.functions["Foo"]; !ok {
		t.Fatalf("missing exact Foo function: %#v", project.functions)
	}
	if _, ok := project.functions["foo"]; !ok {
		t.Fatalf("missing exact foo function: %#v", project.functions)
	}
	if _, ok := project.functions["FOO"]; ok {
		t.Fatalf("folded function unexpectedly present: %#v", project.functions)
	}
	if _, ok := project.globalDecls["USER_V"]; !ok {
		t.Fatalf("missing exact USER_V variable: %#v", project.globalDecls)
	}
	if _, ok := project.globalDecls["user_v"]; !ok {
		t.Fatalf("missing exact user_v variable: %#v", project.globalDecls)
	}
	main, ok := project.functions["MAIN"]
	if !ok || len(main.Labels) != 2 {
		t.Fatalf("labels = %#v", main.Labels)
	}
	if _, ok := main.Labels["L"]; !ok {
		t.Fatalf("missing exact L label: %#v", main.Labels)
	}
	if _, ok := main.Labels["l"]; !ok {
		t.Fatalf("missing exact l label: %#v", main.Labels)
	}
	if value := project.functionSummaries["Foo"].ReturnValue; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("Foo summary = %#v", project.functionSummaries["Foo"])
	}
	if value := project.functionSummaries["foo"].ReturnValue; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("foo summary = %#v", project.functionSummaries["foo"])
	}
}
