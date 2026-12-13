package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestSummaryEagerPrefixCallPathsRetainSkippedOccurrencesAsDead(t *testing.T) {
	line := flowir.NewStatementIR(flowir.Location{File: "main.erb", Line: 1}, flowir.ParseStatement("RETURNF GCLEAR(-1, STOP())"))
	live, dead, parsed := SummaryStatementCallPaths(line)
	if !parsed || live["STOP"] || !dead["STOP"] {
		t.Fatalf("call paths = live:%v dead:%v parsed:%v", live, dead, parsed)
	}
	line = flowir.NewStatementIR(flowir.Location{File: "main.erb", Line: 1}, flowir.ParseStatement("RETURNF GCLEAR(ARG, STOP())"))
	live, dead, parsed = SummaryStatementCallPaths(line)
	if !parsed || !live["STOP"] || dead["STOP"] {
		t.Fatalf("unknown selector call paths = live:%v dead:%v parsed:%v", live, dead, parsed)
	}
	line = flowir.NewStatementIR(flowir.Location{File: "main.erb", Line: 1}, flowir.ParseStatement("RETURNF GCLEAR(-1, STOP())"))
	live, dead, parsed = SummaryStatementCallPaths(line, map[string]bool{"GCLEAR": true})
	if !parsed || !live["STOP"] || dead["STOP"] {
		t.Fatalf("user shadow call paths = live:%v dead:%v parsed:%v", live, dead, parsed)
	}
}

func TestSummaryInvocationsAllDeadRequiresCompleteParsedAssignment(t *testing.T) {
	call := flowcall.SummaryInvocation{Target: "HTML_SUBSTRING", Args: []string{`"new"`, "2"}, BuiltinEffect: contracts.EffectEngine}
	for _, test := range []struct {
		name, source string
		invocations  []flowcall.SummaryInvocation
		want         bool
	}{
		{"dead call", `VALUE = 0 && STRLENS(HTML_SUBSTRING("new",2))`, []flowcall.SummaryInvocation{call}, true},
		{"unrecorded live call", `VALUE = (0 && STRLENS(HTML_SUBSTRING("new",2))) || LIVE()`, []flowcall.SummaryInvocation{call}, false},
		{"unknown branch", `VALUE = FLAG && STRLENS(HTML_SUBSTRING("new",2))`, []flowcall.SummaryInvocation{call}, false},
		{"malformed", `VALUE = 0 && HTML_SUBSTRING(`, []flowcall.SummaryInvocation{call}, false},
		{"formatted", `VALUE = 0 && STRLENS(HTML_SUBSTRING(@"%DYNAMIC%",2))`, []flowcall.SummaryInvocation{call}, false},
		{"unmatched invocation", `VALUE = 0 && STRLENS(HTML_SUBSTRING("new",2))`, []flowcall.SummaryInvocation{{Target: "OTHER"}}, false},
		{"no invocation evidence", `VALUE = 0 && STRLENS(HTML_SUBSTRING("new",2))`, nil, false},
		{"live shadow", `VALUE = GCLEAR(-1,STOP())`, []flowcall.SummaryInvocation{{Target: "GCLEAR", Args: []string{"-1", "STOP()"}}, {Target: "STOP"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(test.source))
			if got := SummaryInvocationsAllDead(ir, test.invocations); got != test.want {
				t.Fatalf("all dead = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSummaryCallPathsHonorNegatedShortCircuit(t *testing.T) {
	for _, source := range []string{"0 !& STOP()", "1 !| STOP()"} {
		line := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("RETURNF "+source))
		live, dead, parsed := SummaryStatementCallPaths(line)
		if !parsed || live["STOP"] || !dead["STOP"] {
			t.Errorf("%s: live=%v dead=%v parsed=%v", source, live, dead, parsed)
		}
		occurrences, excluded, ok := SummaryStatementCallOccurrences(line)
		if !ok || len(occurrences) != 0 || len(excluded) != 1 {
			t.Errorf("%s: live=%v dead=%v parsed=%v", source, occurrences, excluded, ok)
		}
		expression := line.CachedExpression()
		if calls := abstractExpressionCallsIDLive(expression.Arena, expression.Expression, nil); len(calls) != 0 {
			t.Errorf("%s: live return calls=%v", source, calls)
		}
	}
}
