package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type declarationCatalogReader struct {
	paths []string
	files [][]proofsource.Line
}

func (r declarationCatalogReader) FileCount() int { return len(r.files) }

func (r declarationCatalogReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.paths) {
		return ""
	}
	return r.paths[file]
}

func (r declarationCatalogReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.files) {
		return -1
	}
	return len(r.files[file])
}

func (r declarationCatalogReader) FileLine(file, line int) proofsource.Line {
	if file < 0 || file >= len(r.files) || line < 0 || line >= len(r.files[file]) {
		return proofsource.Line{}
	}
	return r.files[file][line]
}

func declarationCatalogPolicy() policy.NamePolicy {
	return policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold, Configured: true}
}
