package frontend

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func loadCSVAliases(root string, sizes map[string][]int, add csvIssue, engines ...string) map[string]map[string]int {
	return loadCSVAliasesWithReader(root, sizes, add, newCSVSourceReader(runtimeEngine(engines)))
}

func loadCSVAliasesWithReader(root string, sizes map[string][]int, add csvIssue, reader *csvSourceReader) map[string]map[string]int {
	sizes = variableSizeSizingView(sizes, reader.ambiguousVariableSizes)
	out := map[string]map[string]int{}
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		reader.reportReadError(dir, err, add)
		return out
	}
	paths := map[string]string{}
	collisions := csvEntryCollisions(entries)
	for _, entry := range entries {
		if entry.IsDir() || collisions[strings.ToLower(entry.Name())] || !strings.EqualFold(filepath.Ext(entry.Name()), ".als") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		isDir, err := runtimeEntryIsDir(path, entry)
		if err != nil || !isDir {
			paths[strings.ToLower(entry.Name())] = path
		}
	}
	for _, entry := range entries {
		loadCSVNameFileWithReader(entry, dir, paths, collisions, sizes, out, add, reader)
		if !reader.erdEnabled || reader.engine != "emuera-em" || entry.IsDir() || collisions[strings.ToLower(entry.Name())] || !strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
			continue
		}
		base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if _, _, supported := csvNameVariable(runtimeConfigInvariantUpper(base)); supported || collisions[strings.ToLower(base+".als")] {
			continue
		}
		variable, dimension, ok := erdFileName(base)
		if ok && !isBuiltinCSVName(variable) {
			if reader.deferUserTables {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			isDir, err := runtimeEntryIsDir(path, entry)
			if err != nil {
				decoded := reader.source(path)
				reader.reportReadError(path, decoded.readErr, add)
				continue
			}
			if isDir {
				continue
			}
			aliasVariable := variable
			if strings.Contains(base, "@") {
				aliasVariable += "@" + strconv.Itoa(dimension)
			}
			aliasPath := paths[strings.ToLower(base+".als")]
			loadMatchingAliasWithReader(aliasPath, out, aliasVariable, true, 0, add, reader)
		}
	}
	return out
}

func loadCSVNameFileWithReader(entry os.DirEntry, dir string, paths map[string]string, collisions map[string]bool, sizes map[string][]int, out map[string]map[string]int, add csvIssue, reader *csvSourceReader) {
	if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".csv") {
		return
	}
	if collisions[strings.ToLower(entry.Name())] {
		return
	}
	base := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
	if !csvNameAvailable(base, reader.engine) {
		return
	}
	variable, lookupNames, supported := csvNameVariable(runtimeConfigInvariantUpper(base))
	dimensions, ok := csvNameDimensionsWithReader(variable, lookupNames, sizes, reader)
	if !supported || !ok || len(dimensions) == 0 {
		return
	}
	if dimensions[len(dimensions)-1] == 0 && csvNameDimensionsAmbiguous(variable, lookupNames, reader) {
		return
	}
	path := filepath.Join(dir, entry.Name())
	isDir, err := runtimeEntryIsDir(path, entry)
	if err != nil {
		decoded := reader.source(path)
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if isDir {
		return
	}
	decoded := reader.source(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if decoded.decodeErr != nil {
		add(path, 1, "ERA158", "cannot decode variable-name CSV")
		return
	}
	if decoded.ambiguous && len(decoded.alternates) > 0 {
		var common map[string]int
		var issues []model.DiagnosticCandidate
		for i, text := range append([]string{decoded.source}, decoded.alternates...) {
			variant, valid := reader.variantReader(path, text)
			if !valid {
				return
			}
			result := make(map[string]map[string]int)
			var diagnostics []model.DiagnosticCandidate
			collect := func(path string, line int, code, message string) {
				diagnostics = append(diagnostics, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
			}
			loadCSVNameFileWithReader(entry, dir, paths, collisions, sizes, result, collect, variant)
			if i == 0 {
				common = result[variable]
				issues = diagnostics
				continue
			}
			for name, index := range common {
				if value, ok := result[variable][name]; !ok || value != index {
					delete(common, name)
				}
			}
			issues = slices.DeleteFunc(issues, func(d model.DiagnosticCandidate) bool { return !slices.Contains(diagnostics, d) })
		}
		if common != nil {
			out[variable] = common
		}
		for _, d := range issues {
			if add != nil {
				add(d.At.File, d.At.Line, d.Code, d.Message)
			}
		}
		return
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		return
	}
	limit := dimensions[len(dimensions)-1]
	loader := csvNameLoader{out: out, variable: variable, lookup: lookupNames, limit: limit, path: path, add: add, fullSpace: reader.fullSpace}
	for _, row := range reader.rows(decoded.source, true) {
		loader.row(row.StartLine, row.Text)
		if loader.aborted {
			break
		}
	}
	loader.finalize()
	if loader.aborted {
		reader.discardLogicalError(path)
	}
	if (decoded.logicalComplete || loader.aborted) && reader.engine == "emuera-em" && !collisions[strings.ToLower(base+".als")] {
		loadMatchingAliasWithReader(paths[strings.ToLower(base+".als")], out, variable, lookupNames, limit, add, reader)
	}
}

func csvDirectoryWithReader(root string, reader *csvSourceReader, add func(string, int, string, string)) (string, bool) {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(projectDir(root), "CSV")
	if err != nil {
		reader.reportReadError(projectDir(root), err, add)
		return "", false
	}
	if ambiguous {
		markAllVariableSizesAmbiguous(reader)
		return "", false
	}
	if len(paths) != 1 {
		return "", false
	}
	return paths[0], true
}

func csvEntryCollisions(entries []os.DirEntry) map[string]bool {
	counts := make(map[string]int, len(entries))
	for _, entry := range entries {
		counts[strings.ToLower(entry.Name())]++
	}
	collisions := make(map[string]bool)
	for name, count := range counts {
		if count > 1 {
			collisions[name] = true
		}
	}
	return collisions
}

var defaultCSVNameSizes = map[string]int{
	"ABL": 100, "TALENT": 1000, "EXP": 100, "MARK": 100,
	"PALAM": 200, "TRAIN": 1000, "ITEM": 1000, "BASE": 100,
	"SOURCE": 1000, "EX": 100, "EQUIP": 100, "TEQUIP": 100,
	"FLAG": 10000, "TFLAG": 1000, "CFLAG": 1000, "TCVAR": 100,
	"CSTR": 100, "STAIN": 1000, "CDFLAG1": 1, "CDFLAG2": 1,
	"STR": 20000, "STRNAME": 20000, "TSTR": 100, "SAVESTR": 100,
	"GLOBAL": 1000, "GLOBALS": 100, "DAY": 100, "TIME": 100, "MONEY": 100,
	"DAYNAME": 100, "TIMENAME": 100, "MONEYNAME": 100,
}

func defaultCSVNameDimensions(variable string) ([]int, bool) {
	variable = csvKey(variable)
	if size, ok := defaultCSVNameSizes[variable]; ok {
		return []int{size}, true
	}
	return nil, false
}

func csvNameDimensions(variable string, sizes map[string][]int) ([]int, bool) {
	name := variable + "NAME"
	if variable == "STR" {
		name = "STRNAME"
	} else if variable == "CDFLAG1" || variable == "CDFLAG2" {
		name = "CDFLAGNAME" + variable[len(variable)-1:]
	}
	main := sizes[variable]
	if variable == "PALAM" {
		if effective := sizes["PALAMNAME"]; len(effective) > 0 {
			return []int{effective[len(effective)-1]}, true
		}
	}
	if len(main) > 0 && main[len(main)-1] == 0 {
		return []int{0}, true
	}
	if variable == "TRAIN" || variable == "ITEM" {
		main = nil
	}
	if variable == "ITEM" && len(sizes["ITEMPRICE"]) > 0 {
		main = sizes["ITEMPRICE"]
	}
	bound := 0
	if len(main) > 0 {
		bound = main[len(main)-1]
	}
	if named := sizes[name]; len(named) > 0 {
		bound = max(bound, named[0])
	}
	if variable == "CDFLAG1" || variable == "CDFLAG2" {
		index := int(variable[len(variable)-1] - '1')
		if dimensions := sizes["CDFLAG"]; index < len(dimensions) {
			if dimensions[index] == 0 {
				return []int{0}, true
			}
			bound = max(bound, dimensions[index])
		}
	}
	if bound > 0 {
		return []int{bound}, true
	}
	return defaultCSVNameDimensions(variable)
}

func csvNameDimensionsWithReader(variable string, lookup bool, sizes map[string][]int, reader *csvSourceReader) ([]int, bool) {
	if variable == "STR" && !lookup && reader.variableSizeLoaded && !reader.variableSizeAborted {
		if reader.ambiguousVariableSizes["STR"] {
			return []int{0}, true
		}
		return reader.strCSVSize, len(reader.strCSVSize) > 0
	}
	if !reader.variableSizeAborted {
		return csvNameDimensions(variable, sizes)
	}
	name := variable + "NAME"
	switch variable {
	case "STR":
		if !lookup {
			name = "STR"
		}
	case "CDFLAG1", "CDFLAG2":
		name = "CDFLAGNAME" + variable[len(variable)-1:]
	}
	if dimensions, ok := sizes[name]; ok {
		return dimensions, len(dimensions) > 0
	}
	return defaultCSVNameDimensions(variable)
}

func csvNameDimensionsAmbiguous(variable string, lookup bool, reader *csvSourceReader) bool {
	if len(reader.ambiguousVariableSizes) == 0 {
		return false
	}
	if variable == "STR" && !lookup && reader.variableSizeLoaded && !reader.variableSizeAborted {
		return reader.ambiguousVariableSizes["STR"]
	}
	unknown := variableSizeSizingView(nil, reader.ambiguousVariableSizes)
	dimensions, ok := csvNameDimensionsWithReader(variable, lookup, unknown, reader)
	return ok && len(dimensions) > 0 && dimensions[len(dimensions)-1] == 0
}

func variableSizeSizingView(sizes map[string][]int, unknown map[string]bool) map[string][]int {
	if len(unknown) == 0 {
		return sizes
	}
	view := make(map[string][]int, len(sizes)+len(unknown))
	maps.Copy(view, sizes)
	for name := range unknown {
		view[name] = []int{0}
		if variable, found := strings.CutSuffix(name, "NAME"); found {
			view[variable] = []int{0}
		}
		switch name {
		case "CDFLAG":
			view["CDFLAG1"], view["CDFLAG2"] = []int{0}, []int{0}
		case "ITEMPRICE":
			view["ITEM"] = []int{0}
		case "JUEL":
			view["PALAM"] = []int{0}
		case "CDFLAGNAME1":
			view["CDFLAG1"] = []int{0}
		case "CDFLAGNAME2":
			view["CDFLAG2"] = []int{0}
		}
	}
	return view
}

type csvNameLoader struct {
	out       map[string]map[string]int
	variable  string
	lookup    bool
	limit     int
	path      string
	add       csvIssue
	fullSpace model.TriState
	indices   map[int]string
	aborted   bool
}

func (c *csvNameLoader) row(line int, source string) {
	source = csvPhysicalLine(source)
	if runtimeCSVLinePrefixAmbiguous(source, c.fullSpace) {
		return
	}
	trimmed := trimRuntimeCSVLinePrefix(source, c.fullSpace != model.TriDisabled)
	fields := strings.Split(trimmed, ",")
	if len(fields) == 0 {
		return
	}
	if strings.HasPrefix(trimmed, ";") {
		return
	}
	if strings.TrimSpace(fields[0]) == "" {
		if len(fields) >= 2 {
			c.issue(line, "ERA160", "variable-name CSV index is not an integer")
		}
		return
	}
	index, err := parseRuntimeInt(fields[0])
	if len(fields) < 2 {
		c.issue(line, "ERA160", "variable-name CSV row has no name")
		return
	}
	name := fields[1]
	if err != nil {
		c.issue(line, "ERA160", "variable-name CSV index is not an integer")
		return
	}
	if c.limit == 0 {
		c.issue(line, "ERA158", fmt.Sprintf("CSV name table %s is disabled", c.variable))
		c.aborted = true
		return
	}
	if index < 0 || index >= c.limit {
		c.issue(line, "ERA158", fmt.Sprintf("CSV name index %d is outside %s size %d", index, c.variable, c.limit))
		return
	}
	if !c.lookup {
		return
	}
	if c.indices == nil {
		c.indices = map[int]string{}
	}
	if previous, exists := c.indices[index]; exists {
		c.issue(line, "ERA160", fmt.Sprintf("duplicate CSV name index %d replaces %q", index, previous))
	}
	c.indices[index] = name
}

func (c *csvNameLoader) issue(line int, code, message string) {
	if c.add != nil {
		c.add(c.path, line, code, message)
	}
}

func (c csvNameLoader) finalize() {
	if !c.lookup {
		return
	}
	names := map[string]int{}
	indices := make([]int, 0, len(c.indices))
	for index := range c.indices {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	for _, index := range indices {
		name := c.indices[index]
		if name == "" {
			continue
		}
		if _, exists := names[name]; exists {
			continue
		}
		names[name] = index
	}
	c.out[c.variable] = names
}

func csvNameVariable(name string) (string, bool, bool) {
	switch name {
	case "STR":
		return "STR", false, true
	case "STRNAME":
		return "STR", true, true
	case "ABL", "EXP", "TALENT", "PALAM", "TRAIN", "MARK", "ITEM", "BASE", "SOURCE", "EX",
		"EQUIP", "TEQUIP", "FLAG", "TFLAG", "CFLAG", "TCVAR", "CSTR", "STAIN", "CDFLAG1", "CDFLAG2",
		"TSTR", "SAVESTR", "GLOBAL", "GLOBALS", "DAY", "TIME", "MONEY":
		return name, true, true
	}
	return "", false, false
}

func csvNameAvailable(name, engine string) bool {
	name = runtimeConfigInvariantUpper(name)
	if _, _, supported := csvNameVariable(name); !supported {
		return false
	}
	switch name {
	case "DAY", "TIME", "MONEY":
		return engine == "emuera-em"
	default:
		return true
	}
}

func loadAliasFileWithReader(path, variable string, size int, names map[string]int, add csvIssue, reader *csvSourceReader) {
	decoded := reader.source(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if decoded.decodeErr != nil {
		add(path, 1, "ERA158", "cannot decode variable-alias file")
		return
	}
	if decoded.ambiguous && len(decoded.alternates) > 0 {
		var common map[string]int
		var issues []model.DiagnosticCandidate
		for i, text := range append([]string{decoded.source}, decoded.alternates...) {
			variant, valid := reader.variantReader(path, text)
			if !valid {
				return
			}
			current := maps.Clone(names)
			var diagnostics []model.DiagnosticCandidate
			collect := func(path string, line int, code, message string) {
				diagnostics = append(diagnostics, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
			}
			loadAliasFileWithReader(path, variable, size, current, collect, variant)
			if i == 0 {
				common = current
				issues = diagnostics
				continue
			}
			for name, index := range common {
				if value, ok := current[name]; !ok || value != index {
					delete(common, name)
				}
			}
			issues = slices.DeleteFunc(issues, func(d model.DiagnosticCandidate) bool { return !slices.Contains(diagnostics, d) })
		}
		maps.Copy(names, common)
		for _, d := range issues {
			if add != nil {
				add(d.At.File, d.At.Line, d.Code, d.Message)
			}
		}
		return
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		return
	}
	aliases := map[string]int{}
	loader := aliasLoader{aliases: aliases, path: path, variable: variable, size: size, add: add, fullSpace: reader.fullSpace}
	for _, row := range reader.rows(decoded.source, true) {
		loader.row(row.StartLine, row.Text)
		if loader.aborted {
			break
		}
	}
	if loader.aborted {
		reader.discardLogicalError(path)
	}
	for alias, index := range aliases {
		if alias == "" {
			continue
		}
		if _, exists := names[alias]; !exists {
			names[alias] = index
		}
	}
}

func loadMatchingAliasWithReader(path string, out map[string]map[string]int, variable string, lookup bool, limit int, add csvIssue, reader *csvSourceReader) {
	if path == "" || !lookup {
		return
	}
	names := out[variable]
	if names == nil {
		names = map[string]int{}
		out[variable] = names
	}
	loadAliasFileWithReader(path, variable, limit, names, add, reader)
}

type aliasLoader struct {
	aliases   map[string]int
	path      string
	variable  string
	size      int
	add       csvIssue
	fullSpace model.TriState
	indices   map[int]bool
	aborted   bool
}

func (c *aliasLoader) row(line int, source string) {
	source = csvPhysicalLine(source)
	if runtimeCSVLinePrefixAmbiguous(source, c.fullSpace) {
		return
	}
	trimmed := trimRuntimeCSVLinePrefix(source, c.fullSpace != model.TriDisabled)
	if trimmed == "" || strings.HasPrefix(trimmed, ";") {
		return
	}
	fields := strings.Split(trimmed, ",")
	if len(fields) == 0 {
		return
	}
	if strings.TrimSpace(fields[0]) == "" {
		if len(fields) >= 2 {
			c.add(c.path, line, "ERA160", "variable-alias index is not an integer")
		}
		return
	}
	index, err := parseRuntimeInt(fields[0])
	if len(fields) < 2 {
		c.add(c.path, line, "ERA160", "variable-alias row has no alias")
		return
	}
	alias := fields[1]
	if err != nil {
		c.add(c.path, line, "ERA160", "variable-alias index is not an integer")
		return
	}
	if c.indices == nil {
		c.indices = map[int]bool{}
	}
	if c.indices[index] {
		c.add(c.path, line, "ERA160", fmt.Sprintf("duplicate CSV alias index %d", index))
	}
	c.indices[index] = true
	if _, exists := c.aliases[alias]; exists {
		c.add(c.path, line, "ERA160", fmt.Sprintf("duplicate CSV alias %q", alias))
		c.aborted = true
		return
	}
	c.aliases[alias] = index
}
