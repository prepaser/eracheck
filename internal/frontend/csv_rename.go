package frontend

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func checkRenameCSVWithReader(root string, sizes map[string][]int, add csvIssue, reader *csvSourceReader) {
	path := renameCSVPathWithReader(root, reader, add)
	if path == "" {
		return
	}
	decoded := reader.source(path)
	reader.discardLogicalError(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if decoded.decodeErr != nil {
		if !reader.renameDecodeReported {
			add(path, 1, "ERA142", "cannot decode _Rename.csv")
			reader.renameDecodeReported = true
		}
		return
	}
	if decoded.ambiguous {
		return
	}
	for n, line := range runtimeSourceLines(decoded.source) {
		n++
		replacement, _, admitted := renameRow(line, reader.engine)
		if !admitted {
			continue
		}
		name, index, ok := csvLiteralIndex(strings.TrimSpace(stripCSVComment(replacement)))
		if !ok {
			continue
		}
		if reader.ambiguousVariableSizes[csvKey(name)] {
			continue
		}
		if size, exists := sizes[csvKey(name)]; !exists || len(size) == 0 {
			continue
		} else if index < 0 || index >= size[0] {
			add(path, n, "ERA142", fmt.Sprintf("_Rename.csv index %d is outside %s size %d", index, name, size[0]))
		}
	}
}

// LoadRenameTable reads the optional pre-parser token substitutions. The
// caller decides whether the table is enabled for a project.
func LoadRenameTable(root string, add func(string, int, string, string), engines ...string) model.RenameTable {
	return loadRenameTableWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func loadRenameTableWithReader(root string, add func(string, int, string, string), reader *csvSourceReader) model.RenameTable {
	path := renameCSVPathWithReader(root, reader, add)
	table := model.RenameTable{Entries: map[string]string{}}
	if path == "" {
		return table
	}
	table.Source = path
	decoded := reader.source(path)
	reader.discardLogicalError(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return table
	}
	if decoded.decodeErr != nil {
		if add != nil && !reader.renameDecodeReported {
			add(path, 1, "ERA142", "cannot decode _Rename.csv")
			reader.renameDecodeReported = true
		}
		return table
	}
	if decoded.ambiguous {
		var common model.RenameTable
		var issues []model.DiagnosticCandidate
		for i, text := range append([]string{decoded.source}, decoded.alternates...) {
			variant, valid := reader.variantReader(path, text)
			if !valid {
				return table
			}
			var current []model.DiagnosticCandidate
			collect := func(path string, line int, code, message string) {
				current = append(current, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
			}
			parsed := loadRenameTableWithReader(root, collect, variant)
			if i == 0 {
				common, issues = parsed, current
				continue
			}
			if !maps.Equal(common.Entries, parsed.Entries) || !slices.Equal(common.Order, parsed.Order) || common.Legacy != parsed.Legacy {
				return table
			}
			issues = slices.DeleteFunc(issues, func(d model.DiagnosticCandidate) bool { return !slices.Contains(current, d) })
		}
		if len(decoded.alternates) == 0 {
			return table
		}
		for _, issue := range issues {
			if add != nil {
				add(issue.At.File, issue.At.Line, issue.Code, issue.Message)
			}
		}
		return common
	}
	for lineNo, line := range runtimeSourceLines(decoded.source) {
		lineNo++
		replacement, alias, ok := renameRow(line, reader.engine)
		if !ok {
			continue
		}
		if old, exists := table.Entries[alias]; exists {
			if old != replacement && add != nil {
				add(path, lineNo, "ERA160", fmt.Sprintf("duplicate _Rename.csv alias %q maps to both %q and %q", alias, old, replacement))
			}
		} else {
			table.Order = append(table.Order, alias)
		}
		table.Entries[alias] = replacement
	}
	table.Legacy = reader.engine == "emuera-1824"
	return table
}

func renameRow(line, engine string) (string, string, bool) {
	if line == "" || strings.HasPrefix(line, ";") {
		return "", "", false
	}
	legacy := strings.Split(line, `\,`)
	last := strings.Split(legacy[len(legacy)-1], ",")
	legacyOK := len(last) >= 2
	legacyValue, legacyAlias := "", ""
	if legacyOK {
		legacy[len(legacy)-1] = last[0]
		legacyValue, legacyAlias = strings.TrimSpace(strings.Join(legacy, ",")), strings.TrimSpace(last[1])
	}
	var parts []string
	start := 0
	for index := range line {
		if line[index] == ',' && (index == 0 || line[index-1] != '\\') {
			parts = append(parts, line[start:index])
			start = index + 1
		}
	}
	parts = append(parts, line[start:])
	modernOK := len(parts) == 2
	modernValue, modernAlias := "", ""
	if modernOK {
		modernValue, modernAlias = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}
	switch engine {
	case "emuera-1824":
		return legacyValue, legacyAlias, legacyOK
	case "emuera-em":
		return modernValue, modernAlias, modernOK
	default:
		return modernValue, modernAlias, modernOK && legacyOK && modernValue == legacyValue && modernAlias == legacyAlias
	}
}

func renameCSVPath(root string) string {
	return renameCSVPathWithReader(root, nil, nil)
}

func renameCSVPathWithReader(root string, reader *csvSourceReader, add func(string, int, string, string)) string {
	path, _ := renameCSVPathStateWithReader(root, reader, add)
	return path
}

func renameCSVPathStateWithReader(root string, reader *csvSourceReader, add func(string, int, string, string)) (string, bool) {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(projectDir(root), filepath.Join("CSV", "_Rename.csv"))
	if err != nil {
		if reader != nil {
			reader.reportReadError(projectDir(root), err, add)
		}
		return "", false
	}
	if ambiguous {
		return "", true
	}
	if len(paths) != 1 {
		return "", false
	}
	return paths[0], false
}

// LoadCSVNameTables loads CSV-backed name tables without requiring a
// VariableSize.csv override. Runtime defaults are used only as validation
// bounds; explicit overrides remain authoritative.
