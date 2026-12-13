package lineage

import (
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

type cfgAuthorityReader struct {
	files map[string][]proofsource.Line
	paths []string
}

func (r cfgAuthorityReader) FileCount() int { return len(r.paths) }
func (r cfgAuthorityReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.paths) {
		return ""
	}
	return r.paths[file]
}
func (r cfgAuthorityReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.paths) {
		return -1
	}
	return len(r.files[r.paths[file]])
}
func (r cfgAuthorityReader) FileLine(file, line int) proofsource.Line {
	if file < 0 || file >= len(r.paths) || line < 0 || line >= len(r.files[r.paths[file]]) {
		return proofsource.Line{}
	}
	return r.files[r.paths[file]][line]
}
