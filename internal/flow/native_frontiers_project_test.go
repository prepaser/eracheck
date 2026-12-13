package flow

import "testing"

func TestNativeRuntimeFrontiers(t *testing.T) {
	for _, test := range []struct {
		name, source string
		division     bool
	}{
		{"wrapped range suppresses stale zero", "@MAIN\n#DIM USER_A,2\nUSER_A:0=0\nVARSET USER_A,1,4294967296,4294967297\nPRINTV 1/USER_A:0\nRETURN\n", false},
		{"wrapped range establishes zero", "@MAIN\n#DIM USER_A,2\nUSER_A:0=1\nVARSET USER_A,0,4294967296,4294967297\nPRINTV 1/USER_A:0\nRETURN\n", true},
		{"rgb invalid red", "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV COLOR_FROMRGB(256,1/USER_X,0)\nRETURN\n", false},
		{"rgb valid red", "@MAIN\n#DIM USER_X\nUSER_X=0\nPRINTV COLOR_FROMRGB(0,1/USER_X,0)\nRETURN\n", true},
		{"convert invalid base", "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X=0\nUSER_S '= CONVERT(1/USER_X,3)\nRETURN\n", false},
		{"convert valid base", "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X=0\nUSER_S '= CONVERT(1/USER_X,10)\nRETURN\n", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, _ := analyzeAuditFiles(t, map[string][]byte{"main.erb": []byte(test.source)})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146"
			}
			if found != test.division {
				t.Fatalf("ERA146 = %v, diagnostics: %+v", found, result.Diagnostics)
			}
		})
	}
}
