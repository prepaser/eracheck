package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestUnknownCommandsRespectWorldAndSource(t *testing.T) {
	source := "@MAIN\n#DIM USER_X\nUSER_X=1\nUSER_X += 1\nUSER_X++\nPRINTL text\nPRINNTL text\nCUSTOMCMD text\nPRINTDATA\nDATA hello\nDATALIST\nunknown data content\nENDLIST\nENDDATA\n[IF FEATURE]\nUNKNOWN_GUARD\n[ENDIF]\nCFLAG:170 == 0\nARG@MAIN = 1\nLOCAL@MAIN:0 = 1\nLOCALS@MAIN = raw text\nRETURN\n"
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, world := range []string{"closed", "open"} {
			t.Run(engine+"/"+world, func(t *testing.T) {
				config := model.Config{Engine: engine, World: world, Builtins: map[string]bool{"CUSTOMCMD": true}}
				loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: engine, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
				if err != nil {
					t.Fatal(err)
				}
				got := semantic.Analyze(loaded.Project, config)
				var unknown []model.DiagnosticCandidate
				for _, d := range got.Candidates {
					if d.Code == "ERA103" || d.Code == "ERA104" {
						unknown = append(unknown, d)
					}
				}
				code := "ERA104"
				if world == "closed" {
					code = "ERA103"
				}
				if len(unknown) != 1 || unknown[0].At.Line != 7 || unknown[0].Code != code || !strings.Contains(unknown[0].Message, "PRINTL") {
					t.Fatalf("unknown=%+v, all=%+v", unknown, got.Candidates)
				}
			})
		}
	}
}
