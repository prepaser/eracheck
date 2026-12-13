package certificate

import flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

func (c *SourceAuthorities) ResetDynamicCalls() {
	if c != nil {
		c.dynamicCalls.Clear()
	}
}

func (c *SourceAuthorities) RecordDynamicCall(at flowir.Location, resolved bool) {
	if c != nil {
		c.dynamicCalls.Store(at, resolved)
	}
}

func (c *SourceAuthorities) UnresolvedDynamicCalls() int {
	if c == nil {
		return 0
	}
	count := 0
	c.dynamicCalls.Range(func(_, value any) bool {
		if resolved, ok := value.(bool); ok && !resolved {
			count++
		}
		return true
	})
	return count
}
