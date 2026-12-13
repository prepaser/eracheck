package model

import (
	"strings"
	"testing"
)

func TestRenameApplyUsesOriginalMatchesAndGlobalReplacement(t *testing.T) {
	table := RenameTable{Entries: map[string]string{"A": "[[B]]", "B": "TARGET"}}
	if got := table.Apply("GOTO [[A]] ; [[B]]\n[[A]]"); got != "GOTO TARGET ; TARGET\n[[B]]" {
		t.Fatalf("rename result = %q", got)
	}
	if got := table.Apply("[[A]]\r[[B]]"); got != "[[B]]\rTARGET" {
		t.Fatalf("CR-separated rename result = %q", got)
	}
}

func TestLegacyRenameUsesDictionaryOrder(t *testing.T) {
	table := RenameTable{Entries: map[string]string{"A": "[[B]]", "B": "TARGET"}, Order: []string{"A", "B"}, Legacy: true}
	if got := table.Apply("@[[A]]\n[[A]][[B]]"); got != "@TARGET\nTARGETTARGET" {
		t.Fatalf("legacy rename result = %q", got)
	}
	table.Order = []string{"B", "A"}
	if got := table.Apply("@[[A]]"); got != "@[[B]]" {
		t.Fatalf("reverse rename result = %q", got)
	}
}

func TestRenameFastPathMatchesSequentialReplacement(t *testing.T) {
	fragments := []string{"", "x", "[", "]", "[[A]]", "[[B]]", "[[[[A]]", "[[missing]]"}
	for _, replacement := range []string{"", "x", "[[A]]y", "[", "]"} {
		table := RenameTable{Entries: map[string]string{"A": replacement, "B": "x"}}
		for _, a := range fragments {
			for _, b := range fragments {
				for _, c := range fragments {
					source := a + b + c
					expected := source
					for _, token := range renameTokenPattern.FindAllString(source, -1) {
						if value, ok := table.Lookup(token[2 : len(token)-2]); ok {
							expected = strings.ReplaceAll(expected, token, value)
						}
					}
					if got := table.Apply(source); got != expected {
						t.Fatalf("replacement %q, source %q: got %q, want %q", replacement, source, got, expected)
					}
					if table.Independent(source) {
						legacy := table
						legacy.Legacy, legacy.Order = true, []string{"A", "B"}
						if got := table.Apply(source); got != legacy.Apply(source) {
							t.Fatalf("independent source %q differed between profiles", source)
						}
					}
				}
			}
		}
	}
}
