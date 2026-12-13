package frontend

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func LoadERDNameTables(root string, enabled bool, add func(string, int, string, string), engines ...string) model.NameTables {
	return LoadERDNameTablesWithSearchAndExcludes(root, enabled, false, nil, add, engines...)
}

// LoadERDNameTablesWithSearch mirrors runtime ERD discovery. ERB .ERD files
// are recursive; SearchSubdirectory does not affect this runtime path.
func LoadERDNameTablesWithSearch(root string, enabled, searchSubdirectories bool, add func(string, int, string, string), engines ...string) model.NameTables {
	return LoadERDNameTablesWithSearchAndExcludes(root, enabled, searchSubdirectories, nil, add, engines...)
}

// LoadERDNameTablesWithSearchAndExcludes mirrors runtime ERD discovery while
// applying project-relative exclusion patterns to the files it loads.
func LoadERDNameTablesWithSearchAndExcludes(root string, enabled, searchSubdirectories bool, excludes []string, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDNameTablesWithSearchAndExcludesAndPolicy(root, enabled, searchSubdirectories, excludes, model.TriEnabled, add, engines...)
}

func loadERDNameTablesWithSearchAndExcludesAndPolicy(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDNameTablesWithSearchAndExcludesAndReplacement(root, enabled, searchSubdirectories, excludes, fullSpace, " ", true, false, add, engines...)
}

func loadERDNameTablesWithSearchAndExcludesAndReplacement(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, replacement string, replacementKnown, replacementAmbiguous bool, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDNameTablesWithSearchAndExcludesAndReplacementDebug(root, enabled, searchSubdirectories, excludes, fullSpace, replacement, replacementKnown, replacementAmbiguous, false, add, engines...)
}

func loadERDNameTablesWithSearchAndExcludesAndReplacementDebug(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, replacement string, replacementKnown, replacementAmbiguous, debug bool, add func(string, int, string, string), engines ...string) model.NameTables {
	_ = searchSubdirectories
	reader := newCSVSourceReader(runtimeEngine(engines))
	reader.debug, reader.fullSpace = debug, fullSpace
	reader.replacement, reader.replacementAmbiguous = replacement, replacementAmbiguous || !replacementKnown
	return loadERDNameTablesWithReader(root, enabled, excludes, add, reader)
}

func loadERDNameTablesWithReader(root string, enabled bool, excludes []string, add csvIssue, reader *csvSourceReader) model.NameTables {
	set := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{}}
	if !enabled {
		return set
	}
	var excludeErr error
	excludes, excludeErr = loaderExcludes(root, excludes)
	if excludeErr != nil {
		if add != nil {
			add(root, 1, "ERA000", excludeErr.Error())
		}
		return set
	}
	root = normalizedProjectRoot(root)
	scanRoot, err := sourceScanRoot(root)
	if err != nil {
		if add != nil && !os.IsNotExist(err) {
			add(projectDir(root), 1, "ERA000", err.Error())
		}
		return set
	}
	if Excluded(root, scanRoot, excludes) {
		reader.userTableUnknown = reader.deferUserTables
		return set
	}
	if reader.collectDirectories {
		reader.directories = append(reader.directories, scanRoot)
	}
	visit := func(path string, entry os.DirEntry, isDir bool) error {
		if isDir && reader.collectDirectories {
			reader.directories = append(reader.directories, path)
		}
		if isDir || !strings.EqualFold(filepath.Ext(entry.Name()), ".erd") {
			return nil
		}
		variable, dimension, ok := erdFileName(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
		if !ok {
			return nil
		}
		explicit := strings.Contains(strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())), "@")
		table, loaded := loadNameTableFileWithReader(path, variable, dimension, explicit, 0, nameTableLoadOptions{
			caseSensitive: true, preserveRaw: true, warnDuplicateIndex: true, warnMalformedRow: true, ambiguousDuplicateName: true,
		}, add, reader)
		if loaded {
			reader.recordUserTableSource(root, excludes, path, table, true, add)
			mergeNameTable(&set, table, add)
		} else if reader.deferUserTables {
			reader.recordUserTableSource(root, excludes, path, model.NameTable{Variable: variable, Dimension: dimension, Explicit: explicit, SourceAmbiguous: true}, true, add)
		}
		return nil
	}
	var issues []sourceDiscoveryIssue
	walkErr := walkRuntimeDirectoriesWithPolicy(scanRoot, func(path string, entry os.DirEntry) bool {
		if path == scanRoot || !Excluded(root, path, excludes) {
			return false
		}
		reader.recordExcludedUserTable(path, entry, true)
		return true
	}, visit, &issues, func(path string, entry os.DirEntry) bool {
		return runtimeSourceWalkRelevant(path, entry) || strings.EqualFold(filepath.Ext(entry.Name()), ".erd")
	})
	for _, issue := range issues {
		if _, exists := reader.readErrors[issue.path]; !exists {
			reader.readErrors[issue.path] = issue.err
		}
		reader.reportReadError(issue.path, issue.err, add)
		if strings.EqualFold(filepath.Ext(issue.path), ".erd") {
			base := strings.TrimSuffix(filepath.Base(issue.path), filepath.Ext(issue.path))
			if variable, dimension, ok := erdFileName(base); ok {
				reader.sources[issue.path] = csvSourceResult{readErr: issue.err}
				table := model.NameTable{Variable: variable, Dimension: dimension, Explicit: strings.Contains(base, "@"), SourceAmbiguous: true}
				reader.recordUserTableSource(root, excludes, issue.path, table, true, add)
			}
		}
	}
	if walkErr != nil {
		reader.userTableUnknown = reader.deferUserTables
		for key, table := range set.Tables {
			table.Ambiguous, table.SourceAmbiguous = true, true
			set.Tables[key] = table
		}
	}
	reader.reportPendingReadErrors(add)
	return set
}

func mergeNameTable(set *model.NameTables, table model.NameTable, add func(string, int, string, string)) {
	if set.Tables == nil {
		set.Tables = map[model.NameTableKey]model.NameTable{}
	}
	key := model.NameTableKey{Variable: table.Variable, Dimension: table.Dimension, Explicit: table.Explicit}
	old, exists := set.Tables[key]
	if !exists {
		if table.Names == nil {
			table.Names = map[string]int{}
		}
		if table.Indices == nil {
			table.Indices = map[int]string{}
		}
		set.Tables[key] = table
		return
	}
	if old.Names == nil {
		old.Names = map[string]int{}
	}
	if old.Indices == nil {
		old.Indices = map[int]string{}
	}
	if old.AmbiguousIndices == nil {
		old.AmbiguousIndices = map[int]bool{}
	}
	old.Candidates = append(old.Candidates, table.Candidates...)
	old.DuplicateCandidates = append(old.DuplicateCandidates, table.DuplicateCandidates...)
	old.DuplicateIndexCandidates = append(old.DuplicateIndexCandidates, table.DuplicateIndexCandidates...)
	old.Rows = append(old.Rows, table.Rows...)
	old.Ambiguous = old.Ambiguous || table.Ambiguous
	old.CommonDecoded = false
	old.SourceAmbiguous = old.SourceAmbiguous || table.SourceAmbiguous
	for index := range table.AmbiguousIndices {
		old.AmbiguousIndices[index] = true
	}
	source := ""
	if len(table.Sources) > 0 {
		source = table.Sources[0].Identity
	}
	lines := make(map[int]int, len(table.Rows))
	for _, row := range table.Rows {
		lines[row.Index] = row.Line
	}
	for name, index := range table.Names {
		if previous, duplicate := old.Names[name]; duplicate {
			old.Ambiguous = true
			message := fmt.Sprintf("duplicate name %q in %s maps to %d; previously mapped to %d", name, table.Variable, index, previous)
			if previous == index {
				addNameTableDuplicateIndexCandidate(&old, source, lines[index], "ERA160", message, add)
			} else {
				addNameTableDuplicateNameCandidate(&old, source, lines[index], "ERA160", message, add)
			}
			continue
		}
		if previous, duplicate := old.Indices[index]; duplicate {
			// ERD indices are local to each file. Reusing an index for a
			// different name creates another forward alias, while reverse
			// lookup becomes indeterminate. A duplicate name was handled above.
			if previous != name {
				old.AmbiguousIndices[index] = true
				old.Names[name] = index
				continue
			}
		}
		old.Names[name] = index
		old.Indices[index] = name
	}
	old.Sources = append(old.Sources, table.Sources...)
	set.Tables[key] = old
}

// LoadERDCSVNameTables loads custom user-array tables from top-level CSV.
// Built-in CSV tables remain in LoadCSVNameTables; this function uses ERD
// dimensions 1..3.
func LoadERDCSVNameTables(root string, enabled, searchSubdirectories bool, add func(string, int, string, string), engines ...string) model.NameTables {
	return LoadERDCSVNameTablesWithExcludes(root, enabled, searchSubdirectories, nil, add, engines...)
}

// LoadERDCSVNameTablesWithExcludes loads ERD-shaped user-array tables while
// applying project-relative exclusion patterns.
func LoadERDCSVNameTablesWithExcludes(root string, enabled, searchSubdirectories bool, excludes []string, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDCSVNameTablesWithExcludesAndPolicy(root, enabled, searchSubdirectories, excludes, model.TriEnabled, add, engines...)
}

func loadERDCSVNameTablesWithExcludesAndPolicy(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDCSVNameTablesWithExcludesAndReplacement(root, enabled, searchSubdirectories, excludes, fullSpace, " ", true, false, add, engines...)
}

func loadERDCSVNameTablesWithExcludesAndReplacement(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, replacement string, replacementKnown, replacementAmbiguous bool, add func(string, int, string, string), engines ...string) model.NameTables {
	return loadERDCSVNameTablesWithExcludesAndReplacementDebug(root, enabled, searchSubdirectories, excludes, fullSpace, replacement, replacementKnown, replacementAmbiguous, false, add, engines...)
}

func loadERDCSVNameTablesWithExcludesAndReplacementDebug(root string, enabled, searchSubdirectories bool, excludes []string, fullSpace model.TriState, replacement string, replacementKnown, replacementAmbiguous, debug bool, add func(string, int, string, string), engines ...string) model.NameTables {
	_ = searchSubdirectories
	reader := newCSVSourceReader(runtimeEngine(engines))
	reader.debug, reader.fullSpace = debug, fullSpace
	reader.replacement, reader.replacementAmbiguous = replacement, replacementAmbiguous || !replacementKnown
	return loadERDCSVNameTablesWithReader(root, enabled, excludes, add, reader)
}

func loadERDCSVNameTablesWithReader(root string, enabled bool, excludes []string, add csvIssue, reader *csvSourceReader) model.NameTables {
	set := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{}}
	if !enabled {
		return set
	}
	var excludeErr error
	excludes, excludeErr = loaderExcludes(root, excludes)
	if excludeErr != nil {
		if add != nil {
			add(root, 1, "ERA000", excludeErr.Error())
		}
		return set
	}
	root = normalizedProjectRoot(root)
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		return set
	}
	if Excluded(root, dir, excludes) {
		reader.userTableUnknown = reader.deferUserTables
		return set
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if add != nil && !os.IsNotExist(err) {
			add(dir, 1, "ERA000", err.Error())
		}
		return set
	}
	collisions := csvEntryCollisions(entries)
	visit := func(path string, entry os.DirEntry) error {
		if Excluded(root, path, excludes) {
			reader.recordExcludedUserTable(path, entry, false)
			return nil
		}
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
			return nil
		}
		if collisions[strings.ToLower(entry.Name())] {
			reader.userTableUnknown = reader.deferUserTables
			return nil
		}
		base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		variable, dimension, ok := erdFileName(base)
		if !ok || isBuiltinCSVName(variable) && !reader.deferUserTables {
			return nil
		}
		isDir, err := runtimeEntryIsDir(path, entry)
		if err != nil {
			decoded := reader.source(path)
			reader.reportReadError(path, decoded.readErr, add)
			return nil
		}
		if isDir {
			return nil
		}
		explicit := strings.Contains(base, "@")
		table, loaded := loadNameTableFileWithReader(path, variable, dimension, explicit, 0, nameTableLoadOptions{
			caseSensitive: true, preserveRaw: true, warnDuplicateIndex: true, warnMalformedRow: true, ambiguousDuplicateName: true,
		}, add, reader)
		if loaded {
			reader.recordUserTableSource(root, excludes, path, table, false, add)
			mergeNameTable(&set, table, add)
		} else if reader.deferUserTables {
			reader.recordUserTableSource(root, excludes, path, model.NameTable{Variable: variable, Dimension: dimension, Explicit: explicit, SourceAmbiguous: true}, false, add)
		}
		return nil
	}
	for _, entry := range entries {
		_ = visit(filepath.Join(dir, entry.Name()), entry)
	}
	reader.reportPendingReadErrors(add)
	return set
}

func isBuiltinCSVName(variable string) bool {
	if variable == "VARIABLESIZE" || variable == "_RENAME" || variable == "_REPLACE" || variable == "GAMEBASE" || variable == "DAYNAME" || variable == "TIMENAME" || variable == "MONEYNAME" {
		return true
	}
	_, _, supported := csvNameVariable(variable)
	return supported
}

func erdFileName(base string) (string, int, bool) {
	if base == "" || base != strings.TrimSpace(base) {
		return "", 0, false
	}
	dimension := 1
	if at := strings.LastIndexByte(base, '@'); at >= 0 {
		suffix := base[at+1:]
		if at == 0 || len(suffix) != 1 || suffix[0] < '1' || suffix[0] > '3' {
			return "", 0, false
		}
		dimension, base = int(suffix[0]-'0'), base[:at]
		if base != strings.TrimSpace(base) {
			return "", 0, false
		}
	}
	variable := runtimeConfigInvariantUpper(base)
	return variable, dimension, variable != ""
}
