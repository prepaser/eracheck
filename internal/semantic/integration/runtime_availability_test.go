package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestCommandSelectedRuntimeAvailability(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\nHTML_PRINT_ISLAND \"text\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, TypedOperands: contracts.TypedOperandCommands()})
	if err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := semantic.Analyze(loaded.Project, model.Config{Engine: engine})
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA213"
		}
		if found != (engine == "emuera-1824") {
			t.Fatalf("engine %s: %#v", engine, result.Candidates)
		}
	}
}

func TestArrayCommandRuntimeEarlyExitContracts(t *testing.T) {
	for _, command := range []string{"ARRAYSORT USER_ARRAY,FORWARD,99,0", "ARRAYREMOVE USER_ARRAY,0,-1", "ARRAYREMOVE USER_ARRAY,99,0"} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte("@MAIN\n#DIM USER_ARRAY,3\n"+command+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := frontend.Analyze(frontend.Request{Root: root, TypedOperands: contracts.TypedOperandCommands()})
		if err != nil {
			t.Fatal(err)
		}
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			result := semantic.Analyze(loaded.Project, model.Config{Engine: engine})
			found := false
			for _, candidate := range result.Candidates {
				found = found || candidate.Code == "ERA156"
			}
			want := command == "ARRAYREMOVE USER_ARRAY,0,-1" && engine == "emuera-1824" ||
				command == "ARRAYREMOVE USER_ARRAY,99,0" && engine == "emuera-em"
			if found != want {
				t.Fatalf("%s / %s: %+v", engine, command, result.Candidates)
			}
		}
	}
}
