package source

import (
	"strings"
	"testing"
)

func TestIndependentConditionalUnits(t *testing.T) {
	raw := "@MAIN\n#DIM USER_X\n#DIM USER_Y\nUSER_X=1\nUSER_Y=1\n[IF A]\nUSER_X=0\n[ENDIF]\n[IF B]\nUSER_Y=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n"
	groups, ok := ConditionalUnitGroups([]ConditionalFile{NewConditionalFile(raw, false)})
	if !ok || !IndependentConditionalUnits([]ConditionalFile{NewConditionalFile(raw, false)}, groups) {
		t.Fatal("independent scalar writes rejected")
	}
	for _, changed := range []string{
		strings.Replace(raw, "PRINTV 1/USER_X", "PRINTV 1/(USER_X+USER_Y)", 1),
		strings.Replace(raw, "[IF B]\nUSER_Y=0", "[IF B]\nUSER_X=0", 1),
		strings.Replace(raw, "PRINTV 1/USER_X", "PRINTV USER_F(USER_X)", 1),
		strings.Replace(raw, "SKIPDISP 0", "IF USER_X\nRETURN\nENDIF", 1),
		"#DEFINE USER_X USER_Y\n" + raw,
	} {
		g, valid := ConditionalUnitGroups([]ConditionalFile{NewConditionalFile(changed, false)})
		if valid && IndependentConditionalUnits([]ConditionalFile{NewConditionalFile(changed, false)}, g) {
			t.Fatalf("accepted dependent or unsupported source %q", changed)
		}
	}
}
