package frontend

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type userTableDirectory struct {
	paths      map[string]string
	collisions map[string]bool
	err        error
}

func (r *csvSourceReader) recordExcludedUserTable(path string, entry os.DirEntry, erd bool) {
	if !r.deferUserTables {
		return
	}
	if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
		r.userTableUnknown = true
		return
	}
	ext := ".csv"
	if erd {
		ext = ".erd"
	}
	if !strings.EqualFold(filepath.Ext(entry.Name()), ext) {
		return
	}
	base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
	variable, dimension, ok := erdFileName(base)
	if !ok {
		return
	}
	r.userTableSources = append(r.userTableSources, model.UserTableSource{
		Key:         model.NameTableKey{Variable: variable, Dimension: dimension, Explicit: strings.Contains(base, "@")},
		PrimaryPath: path, PrimaryExcluded: true, CompanionUnknown: true, ERD: erd,
	})
}

func (r *csvSourceReader) userTableDirectory(dir string) userTableDirectory {
	if directory, ok := r.userTableDirectories[dir]; ok {
		return directory
	}
	entries, err := os.ReadDir(dir)
	directory := userTableDirectory{paths: make(map[string]string), collisions: csvEntryCollisions(entries), err: err}
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".als") {
			path := filepath.Join(dir, entry.Name())
			if isDir, err := runtimeEntryIsDir(path, entry); err != nil || !isDir {
				directory.paths[strings.ToLower(entry.Name())] = path
			}
		}
	}
	if r.userTableDirectories == nil {
		r.userTableDirectories = make(map[string]userTableDirectory)
	}
	r.userTableDirectories[dir] = directory
	return directory
}

func (r *csvSourceReader) recordUserTableSource(root string, excludes []string, path string, table model.NameTable, erd bool, add csvIssue) {
	if !r.deferUserTables {
		return
	}
	decoded := r.source(path)
	source := model.UserTableSource{
		Key:   model.NameTableKey{Variable: table.Variable, Dimension: table.Dimension, Explicit: table.Explicit},
		Table: table, PrimaryPath: path, ERD: erd,
		PrimaryUnknown: decoded.readErr != nil || decoded.ambiguous || decoded.logicalAmbiguous,
	}
	if decoded.decodeErr != nil {
		issue := model.DiagnosticCandidate{At: model.Location{File: path, Line: 1, Column: 1}, Code: "ERA158", Message: "cannot decode name table"}
		source.PrimaryError = &issue
		source.Table.Candidates = nil
	} else if !source.PrimaryUnknown && decoded.logicalError != nil {
		source.PrimaryError = &model.DiagnosticCandidate{At: model.Location{File: path, Line: decoded.logicalError.Line, Column: 1}, Code: "ERA159", Message: decoded.logicalError.Message}
	}
	r.discardLogicalError(path)
	directory := r.userTableDirectory(filepath.Dir(path))
	if directory.err != nil {
		r.reportReadError(filepath.Dir(path), directory.err, add)
		source.CompanionUnknown = true
	} else {
		base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		key := strings.ToLower(base + ".als")
		if directory.collisions[key] {
			source.CompanionUnknown = true
		} else if aliasPath := directory.paths[key]; aliasPath != "" {
			source.CompanionPath = aliasPath
			if Excluded(root, aliasPath, excludes) {
				source.CompanionUnknown = true
			} else {
				source.CompanionEvents, source.CompanionUnknown = r.userAliasEvents(aliasPath, add)
			}
		}
	}
	r.userTableSources = append(r.userTableSources, source)
}

func (r *csvSourceReader) userAliasEvents(path string, add csvIssue) ([]model.UserTableAliasEvent, bool) {
	decoded := r.source(path)
	r.discardLogicalError(path)
	if decoded.readErr != nil {
		r.reportReadError(path, decoded.readErr, add)
		return nil, true
	}
	if decoded.decodeErr != nil {
		issue := model.DiagnosticCandidate{At: model.Location{File: path, Line: 1, Column: 1}, Code: "ERA158", Message: "cannot decode variable-alias file"}
		return []model.UserTableAliasEvent{{At: issue.At, Issue: &issue}}, false
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		return nil, true
	}
	var events []model.UserTableAliasEvent
	for _, row := range r.rows(decoded.source, true) {
		source := csvPhysicalLine(row.Text)
		if runtimeCSVLinePrefixAmbiguous(source, r.fullSpace) {
			return events, true
		}
		source = trimRuntimeCSVLinePrefix(source, r.fullSpace != model.TriDisabled)
		if source == "" || strings.HasPrefix(source, ";") {
			continue
		}
		at := model.Location{File: path, Line: row.StartLine, Column: 1}
		fields := strings.Split(source, ",")
		var message string
		var index int
		var err error
		if len(fields) < 2 {
			message = "variable-alias row has no alias"
		} else if index, err = parseRuntimeInt(fields[0]); err != nil {
			message = "variable-alias index is not an integer"
		}
		if message != "" {
			issue := model.DiagnosticCandidate{At: at, Code: "ERA160", Message: message}
			events = append(events, model.UserTableAliasEvent{At: at, Issue: &issue})
		} else {
			events = append(events, model.UserTableAliasEvent{At: at, Name: fields[1], Index: index})
		}
	}
	if decoded.logicalError != nil {
		issue := model.DiagnosticCandidate{At: model.Location{File: path, Line: decoded.logicalError.Line, Column: 1}, Code: "ERA159", Message: decoded.logicalError.Message}
		events = append(events, model.UserTableAliasEvent{At: issue.At, Issue: &issue})
	}
	return events, false
}
