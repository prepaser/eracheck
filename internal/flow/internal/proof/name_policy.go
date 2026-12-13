package proof

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (r fallbackStateReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return flowstate.CombinedReaderIdentifierPolicy([]flowstate.Reader{r.primary, r.fallback})
}

func (r chainedStateReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return flowstate.CombinedReaderIdentifierPolicy(r.readers)
}
