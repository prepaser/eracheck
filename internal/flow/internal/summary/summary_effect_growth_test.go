package summary

import (
	"reflect"
	"testing"
)

func legacyEffectCacheMerge(c *summaryEffectCache, owner string, index int, target string) bool {
	if index >= 0 && len(c.merged[owner]) <= index {
		grown := make([]summaryEffectVersion, index+1)
		copy(grown, c.merged[owner])
		c.merged[owner] = grown
	}
	return c.NeedsMerge(owner, index, target)
}

func TestSummaryEffectGrowthParity(t *testing.T) {
	fast, old := newSummaryEffectCache(nil), newSummaryEffectCache(nil)
	for round := range 3 {
		for i := range 2048 {
			target := "F"
			if i%3 == 0 {
				target = "G"
			}
			if fast.NeedsMerge("OWNER", i, target) != legacyEffectCacheMerge(&old, "OWNER", i, target) {
				t.Fatal(round, i)
			}
		}
		if !reflect.DeepEqual(fast.merged, old.merged) {
			t.Fatal("cached effects differ")
		}
		fast.Bump("G")
		old.Bump("G")
	}
}

func BenchmarkSummaryEffectGrowth(b *testing.B) {
	for _, test := range []struct {
		name  string
		merge func(*summaryEffectCache, string, int, string) bool
	}{
		{"legacy", legacyEffectCacheMerge}, {"amortized", (*summaryEffectCache).NeedsMerge},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				cache := newSummaryEffectCache(nil)
				for i := range 2048 {
					test.merge(&cache, "OWNER", i, "ADD_NAME")
				}
			}
		})
	}
}
