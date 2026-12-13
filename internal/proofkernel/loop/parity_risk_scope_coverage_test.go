package loop

import (
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"testing"
)

func riskScopeWitness(body []string, target int, lines []ExecutionPhysicalLine) RangeWitness {
	statement := ""
	if target >= 0 && target < len(body) {
		statement = body[target]
	}
	return RangeWitness{Body: body, Execution: &ExecutionWitness{
		BodyIndex: target, Statement: statement, BodyLines: lines,
	}}
}

func TestRiskScopeGuardsPreserveNestedBranchesAndSelectStructure(t *testing.T) {
	for _, test := range []struct {
		name       string
		body       []string
		target     int
		want       int
		wantTruths int
	}{
		{
			name: "nested elseif", body: []string{
				"IF A", "IF B", "ELSEIF C", "VALUES:I = 0", "ELSE", "ENDIF", "ENDIF",
			}, target: 3, want: 3, wantTruths: 2,
		},
		{
			name: "else branch", body: []string{"IF A", "ELSE", "VALUES:I = 0"}, target: 2, want: 1,
		},
		{
			name: "selectcase", body: []string{"SELECTCASE I", "CASE 0", "VALUES:I = 0", "ENDSELECT"}, target: 2,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			guards, ok := guardedSafeScopeGuards(&syntax.Arena{}, riskScopeWitness(test.body, test.target, nil))
			if !ok || len(guards) != test.want {
				t.Fatalf("guards = %#v/%v, want %d", guards, ok, test.want)
			}
			truths := 0
			for _, guard := range guards {
				if guard.truth {
					truths++
				}
			}
			if truths != test.wantTruths {
				t.Fatalf("truth guards = %d, want %d", truths, test.wantTruths)
			}
		})
	}
	if _, ok := guardedSafeScopeGuards(&syntax.Arena{}, riskScopeWitness([]string{"ELSE", "VALUES:I = 0"}, 1, nil)); ok {
		t.Fatal("unmatched ELSE received a guard context")
	}
}

func TestRiskScopeGuardsRequirePhysicalSIFAdjacency(t *testing.T) {
	body := []string{"SIF I", "VALUES:I = 0"}
	adjacent := []ExecutionPhysicalLine{{Start: 10, End: 10}, {Start: 11, End: 11}}
	guards, ok := guardedSafeScopeGuards(&syntax.Arena{}, riskScopeWitness(body, 1, adjacent))
	if !ok || len(guards) != 1 || !guards[0].truth {
		t.Fatalf("adjacent SIF guards = %#v/%v", guards, ok)
	}
	separated := []ExecutionPhysicalLine{{Start: 10, End: 10}, {Start: 12, End: 12}}
	guards, ok = guardedSafeScopeGuards(&syntax.Arena{}, riskScopeWitness(body, 1, separated))
	if !ok || len(guards) != 0 {
		t.Fatalf("separated SIF guards = %#v/%v", guards, ok)
	}
	malformed := []string{"SIF I +", "VALUES:I = 0"}
	if _, ok := guardedSafeScopeGuards(&syntax.Arena{}, riskScopeWitness(malformed, 1, adjacent)); ok {
		t.Fatal("malformed adjacent SIF received a guard")
	}
}

func TestRiskScopeRejectsUnsupportedHelperEffects(t *testing.T) {
	arena := &syntax.Arena{}
	expression, ok := parseExpressionIn(arena, "UNSUPPORTED(I)")
	if !ok {
		t.Fatal("unsupported helper fixture did not parse")
	}
	if guardedSafeExpressionsHaveNoUserEffects([]syntax.Ref{expression}, newForExecutionGateResolver(nil)) {
		t.Fatal("unsupported helper was treated as effect-free")
	}
	knownLiteral, ok := parseExpressionIn(arena, "1")
	if !ok || !guardedSafeExpressionsHaveNoUserEffects([]syntax.Ref{knownLiteral}, newForExecutionGateResolver(nil)) {
		t.Fatal("literal guard was rejected")
	}
}

func riskScopeSourceLines(texts []string) []pksource.Line {
	lines := make([]pksource.Line, len(texts))
	for index, text := range texts {
		line := uint32(index + 1)
		lines[index] = pksource.Line{ID: uint64(index + 1), Line: line, EndLine: line, Text: text, Active: true}
	}
	return lines
}

func TestRiskScopeFormattedReturnStopsAtFunctionBoundary(t *testing.T) {
	texts := []string{
		"@MAIN",
		"@FORMATTED(ARG)", "#FUNCTIONS", `RETURNF @"%HELP(ARG)%"`,
		"@PLAIN(ARG)", "#FUNCTIONS", `RETURNF "plain"`,
		"@AFTER(ARG)", "#FUNCTIONS", `RETURNF @"%HELP(ARG)%"`,
	}
	lines := riskScopeSourceLines(texts)
	source := CompileSource("MAIN.ERB", lines)
	if source == nil || !source.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{"MAIN.ERB": lines}))) {
		t.Fatal("formatted-return source catalog did not attach")
	}
	if !source.sourceFunctionHasFormattedReturn("FORMATTED") {
		t.Fatal("formatted return was not found in its function")
	}
	if source.sourceFunctionHasFormattedReturn("PLAIN") {
		t.Fatal("return after plain function boundary was included")
	}
	if source.sourceFunctionHasFormattedReturn("MISSING") {
		t.Fatal("missing function received a formatted return")
	}
}

func TestRiskScopeFormattedReturnRejectsDuplicateDefinitions(t *testing.T) {
	main := riskScopeSourceLines([]string{"@MAIN"})
	first := riskScopeSourceLines([]string{"@HELP(ARG)", "#FUNCTIONS", `RETURNF @"%X(ARG)%"`})
	second := riskScopeSourceLines([]string{"@HELP(ARG)", "#FUNCTIONS", `RETURNF @"%Y(ARG)%"`})
	source := CompileSource("MAIN.ERB", main)
	if source == nil || !source.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{
		"MAIN.ERB": main, "A.ERB": first, "B.ERB": second,
	}))) {
		t.Fatal("duplicate formatted-return catalog did not attach")
	}
	if source.sourceFunctionHasFormattedReturn("HELP") {
		t.Fatal("duplicate formatted helper was authenticated")
	}
}
