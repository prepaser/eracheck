package cfg

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestReplaceConstructionAcrossStateBackends(t *testing.T) {
	for _, source := range []string{
		`REPLACE "a","a","x",++USER_X`,
		`USER_S '= REPLACE("a","a","x",++USER_X)`,
		`USER_S '= "p"+REPLACE("a","a","x",++USER_X)`,
		`PRINTV STRLENS(REPLACE("a","a","x",++USER_X))`,
	} {
		t.Run(source, func(t *testing.T) {
			nodes, edges, _ := stateBackendCompile([]string{source, "PRINTV USER_X"})
			initial := flowvalue.Env{
				"USER_X":                              flowvalue.Constant(1),
				flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1),
			}
			options := stateBackendOptions(nil, "")
			options.RuntimeProof = &flowcertificate.SourceAuthorities{}
			for name, run := range map[string]func() []flowvalue.Env{
				"map": func() []flowvalue.Env {
					return propagateAbstractCFGMapWithOptions(nodes, edges, initial, nil, nil, options)
				},
				"fact": func() []flowvalue.Env {
					return propagateAbstractCFGFactWithOptions(nodes, edges, initial, nil, nil, options)
				},
				"native": func() []flowvalue.Env {
					return propagateAbstractCFGFactNativeTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
				},
				"small": func() []flowvalue.Env {
					return propagateAbstractCFGSmallTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
				},
				"overlay": func() []flowvalue.Env {
					return propagateAbstractCFGOverlayTableWithOptions(nodes, edges, initial, nil, nil, options).Borrowed()
				},
			} {
				t.Run(name, func(t *testing.T) {
					states := run()
					value, ok := states[1]["USER_X"]
					if !ok || value.Min > 2 || value.Max < 3 {
						t.Fatalf("USER_X after first or cached construction = %+v, present %v", value, ok)
					}
				})
			}
		})
	}
}
