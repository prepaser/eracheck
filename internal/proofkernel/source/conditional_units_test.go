package source

import "testing"

func TestConditionalUnitGroupsRetainPriorFileRanges(t *testing.T) {
	raws := []ConditionalFile{

		NewConditionalFile("@USER_A\n[IF A]\nPRINTL a\n[ENDIF]\nRETURN\n", false),

		NewConditionalFile("@USER_B\n[IF B]\nPRINTL b\n[ENDIF]\nRETURN\n", false),

		NewConditionalFile("@USER_C\n[IF A]\nPRINTL c\n[ENDIF]\nRETURN\n", false),
	}
	groups, ok := ConditionalUnitGroups(raws)
	if !ok || len(groups) != 2 {
		t.Fatalf("groups=%+v valid=%t", groups, ok)
	}
	var found int
	for _, group := range groups {
		for _, unit := range group.Units {
			if unit.First != 1 || unit.Last != 5 {
				t.Fatalf("invalid range for file %d: %+v", unit.File, unit)
			}
			found++
		}
	}
	if found != 3 {
		t.Fatalf("expected 3 function units, got %d", found)
	}
}
