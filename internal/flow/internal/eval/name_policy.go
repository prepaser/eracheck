package eval

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (r RecordingStateReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return flowstate.ReaderIdentifierPolicy(r.Source)
}

func (r OverlayStateReader) IdentifierPolicy() pkpolicy.NamePolicy {
	return flowstate.ReaderIdentifierPolicy(r.Parent)
}
