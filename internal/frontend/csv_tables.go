package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func LoadCSVNameTables(root string, sizes map[string][]int, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadCSVNameTablesWithReader(root, sizes, add, newCSVSourceReader(runtimeEngine(engines)))
}

func loadCSVNameTablesWithReader(root string, sizes map[string][]int, add func(string, int, string, string), reader *csvSourceReader) model.NameTables {
	sizes = variableSizeSizingView(sizes, reader.ambiguousVariableSizes)
	set := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{}}
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		markAmbiguousCSVDirectoryTables(root, &set, reader, add)
		return set
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return set
	}
	set.Complete = true
	collisions := csvEntryCollisions(entries)
	aliasPaths := make(map[string]string)
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".als") {
			aliasPaths[strings.ToLower(entry.Name())] = filepath.Join(dir, entry.Name())
		}
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if !csvNameAvailable(base, reader.engine) {
			continue
		}
		variable, lookupNames, supported := csvNameVariable(runtimeConfigInvariantUpper(base))
		if !supported || !lookupNames {
			continue
		}
		key := model.NameTableKey{Variable: variable, Dimension: 0}
		markUnknown := func() {
			set.Tables[key] = model.NameTable{Variable: variable, Dimension: 0, SourceAmbiguous: true, Ambiguous: true}
		}
		if collisions[strings.ToLower(entry.Name())] {
			markUnknown()
			continue
		}
		dimensions, ok := csvNameDimensionsWithReader(variable, lookupNames, sizes, reader)
		if !ok || len(dimensions) == 0 {
			markUnknown()
			continue
		}
		if dimensions[len(dimensions)-1] == 0 {
			if csvNameDimensionsAmbiguous(variable, lookupNames, reader) {
				markUnknown()
			} else if add != nil {
				loadCSVNameFileWithReader(entry, dir, nil, collisions, sizes, map[string]map[string]int{}, add, reader)
			}
			continue
		}
		path := filepath.Join(dir, entry.Name())
		isDir, err := runtimeEntryIsDir(path, entry)
		if err != nil {
			decoded := reader.source(path)
			reader.reportReadError(path, decoded.readErr, add)
			markUnknown()
			continue
		}
		if isDir {
			continue
		}
		table, ok := loadNameTableFileWithReader(path, variable, 0, false, dimensions[len(dimensions)-1], nameTableLoadOptions{
			caseSensitive: true, preserveRaw: true, warnDuplicateIndex: true,
		}, add, reader)
		if !ok {
			markUnknown()
			continue
		}
		aliasName := strings.ToLower(base + ".als")
		if reader.engine != "emuera-1824" && aliasPaths[aliasName] != "" {
			if reader.engine == "common" || collisions[aliasName] {
				table.SourceAmbiguous = true
			} else if !table.SourceAmbiguous {
				alias := reader.source(aliasPaths[aliasName])
				if alias.readErr != nil || alias.decodeErr != nil || alias.ambiguous || alias.logicalAmbiguous || !alias.logicalComplete {
					table.SourceAmbiguous = true
				} else {
					digest := sha256.Sum256([]byte(alias.source))
					table.Sources = append(table.Sources, model.NameTableSource{Identity: aliasPaths[aliasName], Source: alias.source, SHA256: hex.EncodeToString(digest[:])})
				}
			}
		}
		set.Tables[key] = table
	}
	return set
}

func markAmbiguousCSVDirectoryTables(root string, set *model.NameTables, reader *csvSourceReader, add csvIssue) {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(projectDir(root), "CSV")
	if err != nil || !ambiguous {
		return
	}
	mark := func(base string) {
		if !csvNameAvailable(base, reader.engine) {
			return
		}
		variable, lookup, ok := csvNameVariable(runtimeConfigInvariantUpper(base))
		if !ok || !lookup {
			return
		}
		key := model.NameTableKey{Variable: variable, Dimension: 0}
		set.Tables[key] = model.NameTable{Variable: variable, SourceAmbiguous: true, Ambiguous: true}
	}
	for _, path := range paths {
		entries, err := os.ReadDir(path)
		if err != nil {
			reader.reportReadError(path, err, add)
			for name := range frozenVariableSizeSpecs {
				mark(name)
			}
			for _, name := range []string{"TRAIN", "CDFLAG1", "CDFLAG2", "STRNAME"} {
				mark(name)
			}
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
				mark(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
			}
		}
	}
}

type nameTableLoadOptions struct {
	caseSensitive          bool
	preserveRaw            bool
	warnDuplicateIndex     bool
	warnMalformedRow       bool
	ambiguousDuplicateName bool
}

func loadNameTableFileWithReader(path, variable string, dimension int, explicit bool, limit int, options nameTableLoadOptions, add func(string, int, string, string), reader *csvSourceReader) (model.NameTable, bool) {
	table := model.NameTable{
		Variable: variable, Dimension: dimension, Explicit: explicit, CaseSensitive: options.caseSensitive, FullSpace: reader.fullSpace,
		ContinuationReplacement: reader.replacement, ContinuationReplacementKnown: !reader.replacementAmbiguous, Size: limit,
		Names: map[string]int{}, Indices: map[int]string{},
	}
	decoded := reader.source(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return model.NameTable{}, false
	}
	if decoded.decodeErr != nil {
		table.Ambiguous, table.SourceAmbiguous = true, true
		addNameTableCandidate(&table, path, 1, "ERA158", "cannot decode name table", add)
		return table, true
	}
	if decoded.ambiguous {
		if common, ok := commonNameTable(path, variable, dimension, explicit, limit, options, decoded, reader, add); ok {
			return common, true
		}
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		table.Ambiguous, table.SourceAmbiguous = true, true
		return table, true
	}
	digest := sha256.Sum256([]byte(decoded.source))
	table.Sources = []model.NameTableSource{{Identity: path, Source: decoded.source, SHA256: hex.EncodeToString(digest[:])}}
	indexLines := map[int]int{}
	for _, logical := range reader.rows(decoded.source, true) {
		lineNo, line := logical.StartLine, logical.Text
		row := csvPhysicalLine(line)
		if !options.preserveRaw {
			row = stripCSVComment(row)
			row = strings.TrimSpace(row)
		} else {
			if runtimeCSVLinePrefixAmbiguous(row, reader.fullSpace) {
				table.Ambiguous, table.SourceAmbiguous = true, true
				continue
			}
			row = trimRuntimeCSVLinePrefix(row, reader.fullSpace != model.TriDisabled)
			if row == "" || strings.HasPrefix(row, ";") {
				continue
			}
		}
		fields := strings.Split(row, ",")
		if len(fields) == 0 {
			continue
		}
		if strings.TrimSpace(fields[0]) == "" {
			if len(fields) >= 2 && (options.warnDuplicateIndex || options.warnMalformedRow) {
				addNameTableCandidate(&table, path, lineNo, "ERA160", "name table index is not an integer", add)
			}
			continue
		}
		index, err := parseRuntimeInt(fields[0])
		if len(fields) < 2 {
			if options.warnDuplicateIndex || options.warnMalformedRow {
				addNameTableCandidate(&table, path, lineNo, "ERA160", "name table row has no name", add)
			}
			continue
		}
		name := fields[1]
		if !options.preserveRaw {
			name = strings.TrimSpace(name)
		}
		if !options.caseSensitive {
			name = csvKey(name)
		}
		if err != nil {
			if options.warnDuplicateIndex || options.warnMalformedRow {
				addNameTableCandidate(&table, path, lineNo, "ERA160", "name table index is not an integer", add)
			}
			continue
		}
		table.Rows = append(table.Rows, model.NameTableRow{Index: index, Name: name, Line: lineNo, Source: path})
		if name == "" && !options.preserveRaw {
			continue
		}
		if limit > 0 && (index < 0 || index >= limit) {
			addNameTableCandidate(&table, path, lineNo, "ERA158", fmt.Sprintf("name table index %d is outside %s size %d", index, variable, limit), add)
			continue
		}
		if _, duplicate := table.Indices[index]; duplicate && options.warnDuplicateIndex {
			addNameTableDuplicateIndexCandidate(&table, path, lineNo, "ERA160", fmt.Sprintf("duplicate name table index %d replaces the previous value", index), add)
		}
		indexLines[index] = lineNo
		table.Indices[index] = name
	}
	indices := make([]int, 0, len(table.Indices))
	for index := range table.Indices {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		name := table.Indices[index]
		if name == "" {
			continue
		}
		if previous, exists := table.Names[name]; exists {
			if options.ambiguousDuplicateName {
				table.Ambiguous = true
				addNameTableDuplicateNameCandidate(&table, path, indexLines[index], "ERA160", fmt.Sprintf("duplicate name %q maps to both %d and %d", name, previous, index), add)
			}
			continue
		}
		table.Names[name] = index
	}
	return table, true
}

func commonNameTable(path, variable string, dimension int, explicit bool, limit int, options nameTableLoadOptions, decoded csvSourceResult, reader *csvSourceReader, add csvIssue) (model.NameTable, bool) {
	if len(decoded.alternates) == 0 {
		return model.NameTable{}, false
	}
	var common model.NameTable
	var diagnostics []model.DiagnosticCandidate
	for i, text := range append([]string{decoded.source}, decoded.alternates...) {
		variant, ok := reader.variantReader(path, text)
		if !ok {
			return model.NameTable{}, false
		}
		var current []model.DiagnosticCandidate
		collect := func(path string, line int, code, message string) {
			current = append(current, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
		}
		table, ok := loadNameTableFileWithReader(path, variable, dimension, explicit, limit, options, collect, variant)
		if !ok || table.Ambiguous || table.SourceAmbiguous {
			return model.NameTable{}, false
		}
		if i == 0 {
			common = table
			common.Names = maps.Clone(table.Names)
			common.Indices = maps.Clone(table.Indices)
			common.AmbiguousIndices = maps.Clone(table.AmbiguousIndices)
			diagnostics = current
			continue
		}
		presentRows := make(map[model.NameTableRow]bool, len(table.Rows))
		for _, row := range table.Rows {
			presentRows[row] = true
		}
		common.Rows = slices.DeleteFunc(common.Rows, func(row model.NameTableRow) bool { return !presentRows[row] })
		common.Candidates = slices.DeleteFunc(common.Candidates, func(d model.DiagnosticCandidate) bool { return !slices.Contains(table.Candidates, d) })
		common.DuplicateCandidates = slices.DeleteFunc(common.DuplicateCandidates, func(d model.DiagnosticCandidate) bool { return !slices.Contains(table.DuplicateCandidates, d) })
		common.DuplicateIndexCandidates = slices.DeleteFunc(common.DuplicateIndexCandidates, func(d model.DiagnosticCandidate) bool { return !slices.Contains(table.DuplicateIndexCandidates, d) })
		for name, value := range common.Names {
			if other, found := table.Names[name]; !found || other != value {
				delete(common.Names, name)
			}
		}
		for index, value := range common.Indices {
			if other, found := table.Indices[index]; !found || other != value {
				delete(common.Indices, index)
				if common.AmbiguousIndices == nil {
					common.AmbiguousIndices = make(map[int]bool)
				}
				common.AmbiguousIndices[index] = true
			}
		}
		for index := range table.AmbiguousIndices {
			if common.AmbiguousIndices == nil {
				common.AmbiguousIndices = make(map[int]bool)
			}
			common.AmbiguousIndices[index] = true
			delete(common.Indices, index)
		}
		diagnostics = slices.DeleteFunc(diagnostics, func(d model.DiagnosticCandidate) bool { return !slices.Contains(current, d) })
	}
	common.SourceAmbiguous = true
	common.CommonDecoded = true
	common.Sources = nil
	for _, issue := range diagnostics {
		if add != nil {
			add(issue.At.File, issue.At.Line, issue.Code, issue.Message)
		}
	}
	return common, true
}

func addNameTableCandidate(table *model.NameTable, path string, line int, code, message string, add func(string, int, string, string)) {
	candidate := model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message}
	table.Candidates = append(table.Candidates, candidate)
	if add != nil {
		add(path, line, code, message)
	}
}

func addNameTableDuplicateIndexCandidate(table *model.NameTable, path string, line int, code, message string, add func(string, int, string, string)) {
	candidate := model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message}
	table.Candidates = append(table.Candidates, candidate)
	table.DuplicateCandidates = append(table.DuplicateCandidates, candidate)
	table.DuplicateIndexCandidates = append(table.DuplicateIndexCandidates, candidate)
	if add != nil {
		add(path, line, code, message)
	}
}

func addNameTableDuplicateNameCandidate(table *model.NameTable, path string, line int, code, message string, add func(string, int, string, string)) {
	candidate := model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message}
	table.Candidates = append(table.Candidates, candidate)
	table.DuplicateCandidates = append(table.DuplicateCandidates, candidate)
	if add != nil {
		add(path, line, code, message)
	}
}

// LoadERDNameTables discovers .ERD files below the source tree. A disabled
// UseERD setting deliberately returns no tables.
