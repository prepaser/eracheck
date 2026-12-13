package summary

import (
	"slices"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
)

// summaryEffectCache remembers which version of each callee's effect surface
// has already been adapted at an owner call site. Return and post-state facts
// are intentionally not cached here: they have different invalidation rules.
type summaryEffectCache struct {
	generation map[string]uint64
	merged     map[string][]summaryEffectVersion
}

type summaryEffectVersion struct {
	target     string
	generation uint64
}

func newSummaryEffectCache(summaries map[string]flowcall.Summary) summaryEffectCache {
	generation := make(map[string]uint64, len(summaries))
	for name := range summaries {
		generation[name] = 1
	}
	return summaryEffectCache{
		generation: generation,
		merged:     make(map[string][]summaryEffectVersion),
	}
}

func (c *summaryEffectCache) Bump(name string) {
	if c.generation == nil {
		c.generation = map[string]uint64{}
	}
	if c.generation[name] == ^uint64(0) {
		c.merged = make(map[string][]summaryEffectVersion)
		c.generation[name] = 1
		return
	}
	c.generation[name]++
}

func (c *summaryEffectCache) NeedsMerge(owner string, index int, target string) bool {
	if index < 0 {
		return true
	}
	versions := c.merged[owner]
	if len(versions) <= index {
		versions = slices.Grow(versions, index+1-len(versions))[:index+1]
		c.merged[owner] = versions
	}
	current := c.generation[target]
	if current == 0 {
		current = 1
		c.generation[target] = current
	}
	if versions[index].target == target && versions[index].generation == current {
		return false
	}
	versions[index] = summaryEffectVersion{target: target, generation: current}
	return true
}
