package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstTargetAdmissionPreservesConstructionOrder(t *testing.T) {
	commands := map[string]string{
		"VARSET": "VARSET USER_%s,%s", "ARRAYSHIFT": "ARRAYSHIFT USER_%s,1,%s",
		"CVARSET": "CVARSET %s,0,%s", "ARRAYREMOVE": "ARRAYREMOVE USER_%s,%s,1",
		"ARRAYSORT": "ARRAYSORT USER_%s,FORWARD,%s,1", "SETBIT": "SETBIT USER_%s,%s",
		"CLEARBIT": "CLEARBIT USER_%s,%s", "INVERTBIT": "INVERTBIT USER_%s,%s",
	}
	for command, format := range commands {
		for _, test := range []struct {
			name, target, expr string
			zero               bool
		}{
			{"constant dynamic", "C", "1/USER_X", false},
			{"constant literal", "C", "1/0", command != "ARRAYSORT"},
			{"mutable dynamic", "A", "1/USER_X", true},
		} {
			t.Run(command+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				target := test.target
				if command == "CVARSET" {
					target = "USER_C"
					if test.target == "A" {
						target = "CFLAG"
					}
				}
				source := "@MAIN\n#DIM USER_X\n#DIM USER_A,3\n#DIM CONST USER_C,3 = 0,0,0\nUSER_X=0\n" + fmt.Sprintf(format, target, test.expr) + "\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0644)
				for _, reduction := range []string{"YES", "NO"} {
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0644)
					for _, engine := range []string{testEngineEM, testEngine1824} {
						result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
						if err != nil {
							t.Fatal(err)
						}
						zero := false
						for _, diagnostic := range result.Diagnostics {
							if diagnostic.Code == "ERA146" {
								zero = true
							}
						}
						if zero != test.zero {
							t.Errorf("%s/%s: ERA146 = %v, want %v: %+v", engine, reduction, zero, test.zero, result.Diagnostics)
						}
					}
				}
			})
		}
	}
}
