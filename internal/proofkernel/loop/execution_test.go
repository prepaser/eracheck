package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestExecutionRoots(t *testing.T) {
	for _, test := range []struct {
		input   string
		symbols []string
		valid   bool
	}{
		{"VALUE = VALUES:I", []string{"VALUES"}, true},
		{"PRINTSL VALUES:I", []string{"VALUES"}, true},
		{"PRINTV VALUES:I, 1", []string{"VALUES", ""}, true},
		{"PRINT VALUES:I", nil, false},
		{"PRINTL VALUES:I", nil, false},
	} {
		t.Run(test.input, func(t *testing.T) {
			roots, ok := forExecutionRoots(syntax.NewArena(), test.input, "VALUES", "I", map[string]bool{"VALUE": true})
			if ok != test.valid || len(roots) != len(test.symbols) {
				t.Fatalf("roots=%v ok=%t", roots, ok)
			}
			for i, symbol := range test.symbols {
				if roots[i].Symbol() != symbol {
					t.Fatalf("root %d symbol=%q, want %q", i, roots[i].Symbol(), symbol)
				}
			}
		})
	}
}

func TestExecutionContextStopsAtConditionalBreak(t *testing.T) {
	body := []string{"IF I == 2", "BREAK", "ENDIF", "PRINTS VALUES:I"}
	context, ok := forExecutionStatementContext(syntax.NewArena(), body, nil, 3, "I", 0, 4, 1, nil)
	if !ok {
		t.Fatal("context rejected")
	}
	for i := 0; i <= 4; i++ {
		allowed := false
		for _, interval := range context.allowed {
			allowed = allowed || i >= interval.Lo && i <= interval.Hi
		}
		if allowed != (i < 2) {
			t.Fatalf("counter %d: allowed=%t", i, allowed)
		}
	}
}

func TestExecutionContextContinuePrecedesBreak(t *testing.T) {
	body := []string{"SIF I < 0", "CONTINUE", "SIF I < 0", "BREAK", "PRINTS VALUES:I"}
	lines := make([]ExecutionPhysicalLine, len(body))
	for i := range lines {
		lines[i] = ExecutionPhysicalLine{Start: uint32(i + 1), End: uint32(i + 1)}
	}
	context, ok := forExecutionStatementContext(syntax.NewArena(), body, lines, 4, "I", -2, 4, 1, nil)
	if !ok {
		t.Fatalf("context rejected: %+v", context)
	}
	if first, found := FirstValue(context.allowed, -2, 4, 1); !found || first != 0 {
		t.Fatalf("first reachable iteration = %d, %v; want 0", first, found)
	}
}

func TestUnreachableIterationUsesProgressionAndExitOrder(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		before       []string
		guard        string
		want         bool
	}{
		{"break at target", "FOR I,-3,3", []string{"SIF I==0", "BREAK"}, "IF I==0", true},
		{"break after target", "FOR I,-3,3", []string{"SIF I>0", "BREAK"}, "IF I==0", false},
		{"continue at target", "FOR I,-3,3", []string{"SIF I==0", "CONTINUE"}, "IF I==0", true},
		{"continue before break", "FOR I,-2,5", []string{"SIF I<0", "CONTINUE", "SIF I<0", "BREAK"}, "IF I==0", false},
		{"unknown break", "FOR I,-3,3", []string{"SIF USER_Q", "BREAK"}, "IF I==0", false},
		{"positive stride skips zero", "FOR I,-1,4,2", nil, "IF I==0", true},
		{"positive stride reaches zero", "FOR I,0,4,2", nil, "IF I==0", false},
		{"negative stride skips zero", "FOR I,1,-4,-2", nil, "IF I==0", true},
		{"negative stride reaches zero", "FOR I,0,-4,-2", nil, "IF I==0", false},
		{"counter overflow", "FOR I,9223372036854775806,9223372036854775807,2", nil, "IF I<0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@MAIN", "#DIM I", "#DIM USER_Q", tc.header}
			texts = append(texts, tc.before...)
			texts = append(texts, tc.guard, "VALUES:(-1*I-2)=0", "ENDIF", "NEXT")
			lines := riskScopeSourceLines(texts)
			source := CompileSource("main.erb", lines)
			scope, ok := source.Bind(source.Digest(), 4, uint64(len(texts)-2))
			if !ok {
				t.Fatal("loop scope did not bind")
			}
			if got := scope.CertifiesUnreachableIteration(); got != tc.want {
				t.Fatalf("unreachable = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRepeatedUnreachableIterationCacheRespectsLoopSource(t *testing.T) {
	for _, test := range []struct {
		name, header, secondGuard, secondBody string
		first, second, cached                 bool
	}{
		{"same unreachable blocks", "FOR I,-1,4,2", "IF I==0", "VALUES:(-1*I-2)=0", true, true, true},
		{"same reachable blocks", "FOR I,0,4,2", "IF I==0", "VALUES:(-1*I-2)=0", false, false, false},
		{"different body", "FOR I,-1,4,2", "IF I==0", "VALUES:(-1*I-3)=0", true, true, true},
		{"unreachable counter write", "FOR I,-1,4,2", "IF I==0", "I=0", true, true, true},
		{"reachable counter write", "FOR I,0,4,2", "IF I==0", "I=0", false, false, false},
		{"reversed condition", "FOR I,-1,4,2", "IF 0==I", "VALUES:(-1*I-3)=0", true, true, true},
		{"reversed reachable", "FOR I,0,4,2", "IF 0==I", "VALUES:(-1*I-3)=0", false, false, false},
		{"different reversed condition", "FOR I,-1,4,2", "IF 1==I", "VALUES:(-1*I-2)=0", false, false, false},
		{"different guard", "FOR I,-1,4,2", "IF I==1", "VALUES:(-1*I-2)=0", false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := riskScopeSourceLines([]string{"@MAIN", "#DIM I", test.header, "IF I==0", "VALUES:(-1*I-2)=0", "ENDIF", test.secondGuard, test.secondBody, "ENDIF", "NEXT"})
			source := CompileSource("main.erb", lines)
			first, firstOK := source.Bind(source.Digest(), 3, 5)
			second, secondOK := source.Bind(source.Digest(), 3, 8)
			if !firstOK || !secondOK {
				t.Fatal("loop scope did not bind")
			}
			if got := first.CertifiesUnreachableIteration(); got != test.first {
				t.Fatalf("first access unreachable = %v, want %v", got, test.first)
			}
			if got := second.CertifiesUnreachableIteration(); got != test.second {
				t.Fatalf("second access unreachable = %v, want %v", got, test.second)
			}
			key := repeatedLoopKey{header: first.span.header, policy: source.NamePolicy.Revision()}
			if got := source.repeatedUnreachable[key][second.access]; got != test.cached {
				t.Fatalf("second access cached = %v, want %v", got, test.cached)
			}
		})
	}
}

func TestUnreachableIterationWithOtherStatements(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		before       []string
		after        []string
		want         bool
	}{
		{"array before", "FOR I,-1,4,2", []string{"VALUES:0=1"}, nil, true},
		{"array after", "FOR I,-1,4,2", nil, []string{"VALUES:0=1"}, true},
		{"scalar before", "FOR I,-1,4,2", []string{"X=1"}, nil, true},
		{"print before", "FOR I,-1,4,2", []string{"PRINTL safe"}, nil, true},
		{"repeated access", "FOR I,-1,4,2", nil, []string{"IF I==0", "VALUES:(-1*I-2)=0", "ENDIF"}, true},
		{"descending array before", "FOR I,1,-4,-2", []string{"VALUES:0=1"}, nil, true},
		{"descending repeated access", "FOR I,1,-4,-2", nil, []string{"IF I==0", "VALUES:(-1*I-2)=0", "ENDIF"}, true},
		{"reachable iteration", "FOR I,0,4,2", []string{"VALUES:0=1"}, nil, false},
		{"descending reachable iteration", "FOR I,0,-4,-2", []string{"VALUES:0=1"}, nil, false},
		{"counter assignment", "FOR I,-1,4,2", []string{"I=0"}, nil, false},
		{"counter array assignment", "FOR I,-1,4,2", []string{"I:0=0"}, nil, false},
		{"counter increment in print", "FOR I,-1,4,2", []string{"PRINTV ++I"}, nil, false},
		{"unknown call", "FOR I,-1,4,2", []string{"CALL USER_F"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@MAIN", "#DIM I", "#DIM VALUES,3", "#DIM X", tc.header}
			texts = append(texts, tc.before...)
			texts = append(texts, "IF I==0", "VALUES:(-1*I-2)=0", "ENDIF")
			target := len(texts) - 1
			texts = append(texts, tc.after...)
			texts = append(texts, "NEXT")
			source := CompileSource("main.erb", riskScopeSourceLines(texts))
			scope, ok := source.Bind(source.Digest(), 5, uint64(target))
			if !ok {
				t.Fatal("loop scope did not bind")
			}
			if got := scope.CertifiesUnreachableIteration(); got != tc.want {
				t.Fatalf("unreachable = %v, want %v", got, tc.want)
			}
		})
	}
}
