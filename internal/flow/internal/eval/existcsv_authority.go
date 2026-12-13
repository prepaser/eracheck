package eval

import proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

func (r OverlayStateReader) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return ReaderExistCSV(r.Parent)
}
