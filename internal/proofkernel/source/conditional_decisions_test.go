package source

import (
	"fmt"
	"strings"
	"testing"
)

func concreteGuardRows(raw string, choice map[string]bool) string {
	type frame struct{ current, taken bool }
	var stack []frame
	var out strings.Builder
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			key := line[1 : len(line)-1]
			switch {
			case strings.Fields(key)[0] == "IF":
				v := choice[strings.Fields(key)[1]]
				stack = append(stack, frame{v, v})
			case strings.Fields(key)[0] == "ELSEIF":
				top := &stack[len(stack)-1]
				v := choice[strings.Fields(key)[1]]
				top.current = !top.taken && v
				top.taken = top.taken || v
			case key == "ELSE":
				top := &stack[len(stack)-1]
				top.current = !top.taken
				top.taken = true
			case key == "ENDIF":
				stack = stack[:len(stack)-1]
			}
		} else if len(stack) != 0 && stack[len(stack)-1].current {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func TestConditionalUnitChoicesCoverActiveRows(t *testing.T) {
	for _, raw := range []string{
		"@MAIN\n[IF  A]\nPRINTL a\n[ELSEIF\tB]\nPRINTL b\n[ELSE]\nPRINTL c\n[ENDIF]\n",
		"@MAIN\n[IF A]\nPRINTL a\n[ELSEIF B]\nPRINTL b\n[ELSE]\nPRINTL c\n[ENDIF]\n",
		"@MAIN\n[IF A]\nPRINTL a\n[IF B]\nPRINTL b\n[ELSE]\nPRINTL c\n[ENDIF]\nPRINTL d\n[ELSE]\nPRINTL e\n[ENDIF]\n",
		"@MAIN\n[IF A]\n[IF B]\nPRINTL b\n[ENDIF]\n[ENDIF]\n[IF A]\nPRINTL c\n[ENDIF]\n",
	} {
		groups, ok := ConditionalUnitGroups([]ConditionalFile{NewConditionalFile(raw, false)})
		if !ok || len(groups) != 1 {
			t.Fatalf("groups %+v %t", groups, ok)
		}
		choices, ok := ConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, groups[0], false, 8)
		if !ok {
			t.Fatalf("no choices for %q", raw)
		}
		expected, actual := map[string]bool{}, map[string]bool{}
		for bits := 0; bits < 1<<len(groups[0].Names); bits++ {
			choice := map[string]bool{}
			for i, name := range groups[0].Names {
				choice[name] = bits&(1<<i) != 0
			}
			expected[concreteGuardRows(raw, choice)] = true
		}
		for _, choice := range choices {
			actual[concreteGuardRows(raw, choice)] = true
		}
		if fmt.Sprint(actual) != fmt.Sprint(expected) {
			t.Fatalf("%q expected=%v actual=%v choices=%v", raw, expected, actual, choices)
		}
	}
}

func TestConditionalUnitChoicesLimitsCombinations(t *testing.T) {
	raw := "@MAIN\n[IF A]\nPRINTL a\n[ELSEIF B]\nPRINTL b\n[ELSE]\nPRINTL c\n[ENDIF]\n"
	groups, ok := ConditionalUnitGroups([]ConditionalFile{NewConditionalFile(raw, false)})
	if !ok {
		t.Fatal("groups")
	}
	if _, ok := ConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, groups[0], false, 2); ok {
		t.Fatal("accepted three reachable patterns under limit two")
	}
	choices, ok := ConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, groups[0], false, 3)
	if !ok || len(choices) != 3 {
		t.Fatalf("choices=%v valid=%t", choices, ok)
	}
}

func TestConditionalUnitCoverageRejectsForgedChoices(t *testing.T) {
	raw := "@MAIN\n[IF A]\nPRINTL a\n[ELSEIF B]\nPRINTL b\n[ELSE]\nPRINTL c\n[ENDIF]\n"
	groups, ok := ConditionalUnitGroups([]ConditionalFile{NewConditionalFile(raw, false)})
	if !ok {
		t.Fatal("groups")
	}
	choices, ok := ConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, groups[0], false, 4)
	if !ok || !VerifyConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, choices, false) {
		t.Fatal("valid choices rejected")
	}
	if VerifyConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, choices[:len(choices)-1], false) {
		t.Fatal("accepted incomplete coverage")
	}
	forged := append([]map[string]bool(nil), choices...)
	forged[1] = forged[0]
	if VerifyConditionalUnitChoices([]ConditionalFile{NewConditionalFile(raw, false)}, forged, false) {
		t.Fatal("accepted duplicate choices")
	}
	changed := strings.Replace(raw, "PRINTL b", "[IF C]\nPRINTL b\n[ENDIF]", 1)
	if VerifyConditionalUnitChoices([]ConditionalFile{NewConditionalFile(changed, false)}, choices, false) {
		t.Fatal("accepted changed guard")
	}
}
