package source

import "sort"

// FunctionNames returns the normalized, unique function headers in the
// immutable snapshot. Ambiguous headers are retained so callers can reject
// them instead of treating a duplicate as unavailable.
func (c *Catalog) FunctionNames() []string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	seen := make(map[string]bool)
	for _, file := range c.files {
		for _, header := range file.Headers {
			if header.Name != "" {
				seen[header.Name] = true
			}
		}
	}
	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
