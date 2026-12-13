package integration

import "github.com/prepaser/eracheck/internal/contracts"

var knownColorNames = func() map[string]bool {
	out := make(map[string]bool, contracts.KnownColorCount())
	for _, name := range contracts.KnownColors() {
		out[name] = true
	}
	return out
}()
