package summary

import (
	"reflect"
	"strings"
	"testing"
)

type postCacheLCG struct{ state uint32 }

func (r *postCacheLCG) next(limit int) int {
	r.state = r.state*1664525 + 1013904223
	return int(r.state % uint32(limit))
}

func generatedPostCacheBody(r *postCacheLCG, caseIndex int) (string, map[int]bool) {
	parts := []string{
		"IF TARGET\nGLOBAL = 1\nELSE\nGLOBAL = 2\nENDIF",
		"IF TARGET\nRETURN\nENDIF\nGLOBAL = 3",
		"FOR I, 0, 3\nGLOBAL += I\nNEXT",
		"ARG:0 = 4\nGLOBAL:0 = 5",
		"DELALLCHARA\nADDVOIDCHARA",
		"MAP_CREATE \"generated-map\"\nMAP_RELEASE \"generated-map\"",
	}
	selected := map[int]bool{}
	count := 1 + r.next(5)
	if caseIndex < len(parts) {
		count = caseIndex + 1
	}
	var body strings.Builder
	for i := 0; i < count; i++ {
		choice := i
		if caseIndex >= len(parts) {
			choice = r.next(len(parts))
		}
		selected[choice] = true
		if body.Len() != 0 {
			body.WriteByte('\n')
		}
		body.WriteString(parts[choice])
	}
	if caseIndex%7 != 0 {
		body.WriteString("\nRETURN")
	}
	return body.String(), selected
}

func TestSummaryPostCacheGeneratedFixedSeedParity(t *testing.T) {
	rng := postCacheLCG{state: 0x5eed1234}
	seen := map[int]bool{}
	for caseIndex := 0; caseIndex < 64; caseIndex++ {
		body, selected := generatedPostCacheBody(&rng, caseIndex)
		for choice := range selected {
			seen[choice] = true
		}
		cached, components := postCacheFixture(body, false)
		uncached, otherComponents := postCacheFixture(body, true)
		cached.Solve(components)
		uncached.Solve(otherComponents)
		if !reflect.DeepEqual(cached.candidates, uncached.candidates) {
			t.Fatalf("case %d candidate mismatch:\n%s", caseIndex, body)
		}
		if !reflect.DeepEqual(cached.summaries, uncached.summaries) {
			t.Fatalf("case %d summary/certification mismatch:\n%s", caseIndex, body)
		}

	}
	for choice := 0; choice < 6; choice++ {
		if !seen[choice] {
			t.Fatalf("fixed-seed generator never exercised template %d", choice)
		}
	}
}
