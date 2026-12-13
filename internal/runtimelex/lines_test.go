package runtimelex

import "testing"

func TestLinesPreservesInnerTrailingText(t *testing.T) {
	result := Lines("{\nA\n{ \nB\n}\n", Policy{Replacement: " "})
	if !result.Complete || len(result.Rows) != 1 {
		t.Fatalf("result = %#v", result)
	}
	if result.Rows[0].Text != "A {  B " || result.Rows[0].StartLine != 1 || result.Rows[0].EndLine != 5 {
		t.Fatalf("row = %#v", result.Rows[0])
	}
}

func TestLinesRejectsMalformedContinuation(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		line   int
	}{
		{name: "starter tail", source: "{ trailing\nA\n}\n", line: 1},
		{name: "terminator tail", source: "{\nA\n} trailing\n", line: 3},
		{name: "nested starter", source: "{\nA\n{\n}\n", line: 3},
		{name: "unclosed", source: "{\nA\n", line: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := Lines(test.source, Policy{Replacement: " "})
			if result.Complete || result.Error == nil || result.Error.Line != test.line {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestLinesUsesNormalizedReplacement(t *testing.T) {
	result := Lines("{\nA\nB\n}\n", Policy{Replacement: "|", ReplacementKnown: true})
	if !result.Complete || result.Rows[0].Text != "A|B|" {
		t.Fatalf("result = %#v", result)
	}
}

func TestLinesKeepsKnownEmptyReplacement(t *testing.T) {
	result := Lines("{\nA\nB\n}\n", Policy{ReplacementKnown: true})
	if !result.Complete || result.Rows[0].Text != "AB" {
		t.Fatalf("result = %#v", result)
	}
}

func TestLinesBindsFullSpacePolicyAtLineStart(t *testing.T) {
	if result := Lines("　{\nA\nD\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceDisabled}); !result.Complete || len(result.Rows) != 3 {
		t.Fatalf("disabled full-space rows = %#v", result)
	}
	if result := Lines(" \t　 \t　{\nA\n}\n", Policy{Replacement: " ", ReplacementKnown: true, FullSpace: FullSpaceEnabled}); !result.Complete || len(result.Rows) != 1 || result.Rows[0].Text != "A " {
		t.Fatalf("enabled full-space rows = %#v", result)
	}
}

func TestLinesStripsEnabledMarkersWithoutChangingSpans(t *testing.T) {
	result := Lines(" ;!;A\n;#;B\n;^;C\n\";!;literal\"\n", Policy{
		ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersModern, Debug: true,
	})
	if !result.Complete || len(result.Rows) != 4 {
		t.Fatalf("result = %#v", result)
	}
	for i, want := range []string{"    A", "   B", "   C", `";!;literal"`} {
		if result.Rows[i].Text != want || result.Rows[i].StartLine != i+1 || result.Rows[i].EndLine != i+1 {
			t.Errorf("row %d = %#v, want %q", i, result.Rows[i], want)
		}
	}
}

func TestLinesMarkerProfileAndContinuationOrder(t *testing.T) {
	legacy := Lines(";^;A\n{\n;!;B\n}\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersLegacy})
	if !legacy.Complete || len(legacy.Rows) != 2 || legacy.Rows[0].Text != ";^;A" || legacy.Rows[1].Text != "   B" {
		t.Fatalf("legacy rows = %#v", legacy)
	}
	modern := Lines(";^;A\n{\n;!;B\n}\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersModern})
	if !modern.Complete || len(modern.Rows) != 2 || modern.Rows[0].Text != "   A" || modern.Rows[1].Text != "   B" {
		t.Fatalf("modern rows = %#v", modern)
	}
	common := Lines(";^;A\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersCommon})
	if !common.Complete || !common.Ambiguous || common.Rows[0].Text != ";^;A" {
		t.Fatalf("common rows = %#v", common)
	}
}

func TestLinesLeavesInlineMarkersForReadEnabledLineConsumers(t *testing.T) {
	result := Lines("0,name;!;suffix\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersModern})
	if !result.Complete || len(result.Rows) != 1 || result.Rows[0].Text != "0,name;!;suffix" {
		t.Fatalf("inline marker row = %#v", result)
	}
}

func TestLinesKeepsRawContinuationStarterValidation(t *testing.T) {
	result := Lines(";!;{\nA\n}\n", Policy{ReplacementKnown: true, FullSpace: FullSpaceEnabled, Markers: MarkersModern})
	if result.Complete || result.Error == nil || result.Error.Line != 1 {
		t.Fatalf("marked continuation starter = %#v", result)
	}
}
