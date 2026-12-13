package proof

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
)

func (r fallbackStateReader) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	if value, ok := floweval.ReaderExistCSV(r.primary); ok {
		return value, true
	}
	return floweval.ReaderExistCSV(r.fallback)
}

func (r chainedStateReader) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	for _, reader := range r.readers {
		if value, ok := floweval.ReaderExistCSV(reader); ok {
			return value, true
		}
	}
	return proofsource.ExistCSVCapability{}, false
}
