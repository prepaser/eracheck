package semantic

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestProjectionCacheDependencies(t *testing.T) {
	cases := []struct {
		name    string
		checked int
		files   map[string]string
	}{
		{
			name: "headers-macro-and-calls", checked: 1,
			files: map[string]string{
				"a.erh":    "#DEFINE FACTOR 2\n#DIM USER_SHARED,3\n",
				"b.erh":    "#DIM USER_OTHER,2\n",
				"main.erb": "@MAIN\n#DIM USER_X\nUSER_X=1\n[IF FLAG]\nUSER_X=USER_X+FACTOR\n[ELSE]\nUSER_X=USER_X*FACTOR\n[ENDIF]\nCALL Helper, USER_X\nRETURN\n@Helper(ARG=1)\nPRINTV ARG\nRETURN\n@Other\nPRINTV ABS(USER_OTHER:0)\nRETURN\n",
			},
		},
		{
			name: "method-call-and-label", checked: 1,
			files: map[string]string{
				"main.erb": "@MAIN\n#DIM USER_X\n[IF FLAG]\nUSER_X=Method(2)\n[ELSE]\nUSER_X=Method(3)\n[ENDIF]\nCALL Consumer, USER_X\nRETURN\n@Method(ARG=1)\n#FUNCTION\nRETURNF ARG+1\n@Consumer(ARG)\n$again\nPRINTV ARG\nRETURN\n@Independent\nPRINTV ABS(3)\nRETURN\n",
			},
		},
		{
			name: "conditional-declaration", checked: 1,
			files: map[string]string{
				"a.erh":    "#DIM USER_SHARED,3\n",
				"b.erh":    "#DIM USER_OTHER,2\n",
				"main.erb": "@MAIN\n[IF FLAG]\n#DIM USER_X,2\n[ELSE]\n#DIM USER_X,3\n[ENDIF]\nPRINTV USER_X:1\nCALL Helper\nRETURN\n@Helper\nPRINTV USER_SHARED:0\nRETURN\n@Independent\nPRINTV ABS(3)\nRETURN\n",
			},
		},
		{
			name: "conditional-callee", checked: 2,
			files: map[string]string{
				"main.erb": "@MAIN\nCALL Target\nRETURN\n@Target\n#DIM USER_X\n[IF FLAG]\nUSER_X=1+2\n[ELSE]\nUSER_X=3+4\n[ENDIF]\nPRINTV USER_X\nRETURN\n@Independent\nPRINTV ABS(3)\nRETURN\n",
			},
		},
		{
			name: "global-reader", checked: 3,
			files: map[string]string{
				"main.erb": "@MAIN\nCALL Reader\nRETURN\n@Declare\n[IF FLAG]\n#DIM GLOBAL SharedValue,2\n[ELSE]\n#DIM GLOBAL SharedValue,3\n[ENDIF]\nRETURN\n@Reader\nPRINTV SharedValue:2\nRETURN\n@Independent\nPRINTV 5\nRETURN\n",
			},
		},
		{
			name: "transitive-call", checked: 3,
			files: map[string]string{
				"main.erb": "@MAIN\nCALL Reader\nRETURN\n@Reader\nPRINTV Target()\nRETURN\n@Target\n#FUNCTION\n[IF FLAG]\nRETURNF 1\n[ELSE]\nRETURNF 2\n[ENDIF]\n@Independent\nPRINTV 1/0\nRETURN\n",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, source := range tc.files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
			if err != nil {
				t.Fatal(err)
			}
			cache := NewProjectionCache(loaded.Project, config, Analyze(loaded.Project, config))
			if cache == nil {
				t.Fatal("expected a semantic cache for a project with independent functions")
			}
			for _, choice := range []bool{false, true} {
				t.Run(fmt.Sprint(choice), func(t *testing.T) {
					projected, ok := frontend.Reproject(loaded, map[string]bool{"FLAG": choice})
					if !ok {
						t.Fatal("projection failed")
					}
					got, checked, reused, ok := cache.Analyze(projected.Project)
					if !ok || checked != tc.checked || reused != cache.FunctionCount()-checked || reused == 0 {
						t.Fatalf("checked=%d reused=%d ok=%v", checked, reused, ok)
					}
					want := Analyze(projected.Project, config)
					if !reflect.DeepEqual(got, want) {
						t.Fatal("cached result differs from whole-project analysis")
					}
				})
			}
		})
	}
}
