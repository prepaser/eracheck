package analyzer

import (
	"fmt"
	"testing"
)

func TestFormattedCallWithUnknownReturnAppliesCompletedEffects(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, test := range []struct {
			name, expression string
			global           int
			want             bool
		}{
			{"random", "RAND:2", 1, true},
			{"random expression", "RAND:2+1", 1, true},
			{"global", "USER_H", 1, true},
			{"unchanged selection", "RAND:2", 0, false},
			{"zero limit", "RAND:0", 1, false},
			{"unknown limit", "RAND:USER_H", 1, false},
			{"fault", "1/0", 1, false},
			{"recursive", "USER_F()", 1, false},
			{"missing", "USER_MISSING", 1, false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nSKIPDISP 0\nPRINTFORM {USER_F()}\\@USER_G?{1/USER_Z}#ok\\@\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=%d\nRETURNF %s\n", test.global, test.expression)
				result := analyzeFixture(t, map[string]string{"global.erh": "#DIM USER_G\n#DIM USER_H\n", "main.erb": source}, Options{Engine: engine})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 6
				}
				if found != test.want {
					t.Fatalf("FORM division diagnostic = %v, want %v: %+v", found, test.want, result.Diagnostics)
				}
			})
		}
	}
}
