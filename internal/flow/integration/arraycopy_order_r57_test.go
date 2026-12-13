package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayCopyConstructionAndRuntimeNames(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, command, want string
		}{
			{"missing source", "ARRAYCOPY \"USER_MISSING\",TOSTR(1/USER_Z)", "ERA156"},
			{"missing destination", "ARRAYCOPY TOSTR(1/USER_Z),\"USER_MISSING\"", "ERA156"},
			{"constructor fails first", "ARRAYCOPY \"USER_MISSING\",TOSTR(1/0)", "ERA146"},
			{"constructor fails first reversed", "ARRAYCOPY TOSTR(1/0),\"USER_MISSING\"", "ERA146"},
			{"first existing", "ARRAYCOPY \"FLAG\",TOSTR(1/USER_Z)", "ERA146"},
			{"second existing", "ARRAYCOPY TOSTR(1/USER_Z),\"FLAG\"", "ERA146"},
			{"two missing", "ARRAYCOPY \"USER_MISSING\",\"USER_MISSING2\"", "ERA156"},
			{"dynamic source", "ARRAYCOPY TOSTR(USER_N),\"FLAG\"", "ERA156"},
			{"dynamic destination", "ARRAYCOPY \"FLAG\",TOSTR(USER_N)", "ERA156"},
			{"both dynamic missing", "ARRAYCOPY TOSTR(USER_N),TOSTR(USER_N+1)", "ERA156"},
			{"known computed source", "ARRAYCOPY USER_S,\"FLAG\"", ""},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\n#DIMS USER_S\nUSER_Z=0\nUSER_N=99\nUSER_S '= \"FLAG\"\n" + test.command + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var codes []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA156" {
						codes = append(codes, diagnostic.Code)
					}
				}
				if test.want == "" {
					if len(codes) != 0 {
						t.Fatalf("unexpected errors: %+v", result.Diagnostics)
					}
				} else if len(codes) != 1 || codes[0] != test.want {
					t.Fatalf("expected %s once: %+v", test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayCopyDynamicNameRespectsDeclarationsAndWorld(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, source, world string
		}{
			{"existing source", "@MAIN\n#DIM USER_A,3\n#DIMS USER_S\nUSER_S '= \"USER_A\"\nARRAYCOPY USER_S,\"FLAG\"\nRETURN\n", "closed"},
			{"existing destination", "@MAIN\n#DIM USER_A,3\n#DIMS USER_S\nUSER_S '= \"USER_A\"\nARRAYCOPY \"FLAG\",USER_S\nRETURN\n", "closed"},
			{"system source", "@MAIN\n#DIMS USER_S\nUSER_S '= \"FLAG\"\nARRAYCOPY USER_S,\"FLAG\"\nRETURN\n", "closed"},
			{"open source", "@MAIN\n#DIM USER_N\nUSER_N=99\nARRAYCOPY TOSTR(USER_N),\"FLAG\"\nRETURN\n", "open"},
			{"open destination", "@MAIN\n#DIM USER_N\nUSER_N=99\nARRAYCOPY \"FLAG\",TOSTR(USER_N)\nRETURN\n", "open"},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				result := analyzeSource(t, test.source, model.Config{Engine: engine, World: test.world, AnalysisLevel: "full"})
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA156" {
						t.Fatalf("unexpected ARRAYCOPY diagnostic: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}
