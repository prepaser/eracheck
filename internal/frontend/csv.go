package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func loadCSVFacts(root string, engines ...string) (map[string][]int, map[string]map[string]int, []model.DiagnosticCandidate) {
	return loadCSVFactsWithRename(root, runtimeEngine(engines), true, true)
}

func loadCSVFactsWithRename(root, engine string, checkRename, checkReplace bool) (map[string][]int, map[string]map[string]int, []model.DiagnosticCandidate) {
	sizes, aliases, candidates, _ := loadCSVFactsWithRenameReader(root, engine, checkRename, checkReplace)
	return sizes, aliases, candidates
}

func loadCSVFactsWithRenameReader(root, engine string, checkRename, checkReplace bool) (map[string][]int, map[string]map[string]int, []model.DiagnosticCandidate, *csvSourceReader) {
	reader := newCSVSourceReader(engine)
	return loadCSVFactsWithReader(root, engine, checkRename, checkReplace, reader)
}

func loadCSVFactsWithReader(root, engine string, checkRename, checkReplace bool, reader *csvSourceReader) (map[string][]int, map[string]map[string]int, []model.DiagnosticCandidate, *csvSourceReader) {
	var candidates []model.DiagnosticCandidate
	add := func(path string, line int, code, message string) {
		candidates = append(candidates, model.DiagnosticCandidate{
			At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message,
		})
	}
	sizes := loadVariableSizesWithReader(root, add, reader)
	aliases := loadCSVAliasesWithReader(root, sizes, add, reader)
	if checkRename {
		checkRenameCSVWithReader(root, sizes, add, reader)
	}
	if checkReplace {
		checkReplaceCSVWithReader(root, add, reader)
	}
	return sizes, aliases, candidates, reader
}

type csvIssue func(string, int, string, string)

type csvSourceReader struct {
	engine                 string
	variableSizeNameMatch  model.NameMatch
	debug                  bool
	replacement            string
	replacementAmbiguous   bool
	fullSpace              model.TriState
	erdEnabled             bool
	deferUserTables        bool
	collectDirectories     bool
	directories            []string
	userTableSources       []model.UserTableSource
	userTableUnknown       bool
	userTableDirectories   map[string]userTableDirectory
	sources                map[string]csvSourceResult
	renameDecodeReported   bool
	readErrors             map[string]error
	readErrorsReported     map[string]bool
	logicalErrors          map[string]*runtimelex.Error
	logicalErrorsReported  map[string]bool
	ambiguousVariableSizes map[string]bool
	variableSizeAborted    bool
	variableSizeLoaded     bool
	variableSizeOrder      int
	variableSizeLast       map[string]int
	strCSVSize             []int
}

type csvSourceResult struct {
	source           string
	found            bool
	ambiguous        bool
	logicalComplete  bool
	logicalError     *runtimelex.Error
	logicalAmbiguous bool
	readErr          error
	decodeErr        error
}

func newCSVSourceReader(engine string) *csvSourceReader {
	match := model.NameMatchUnknown
	switch engine {
	case "emuera-em":
		match = model.NameMatchExact
	case "emuera-1824":
		match = model.NameMatchFold
	}
	return &csvSourceReader{
		engine: runtimeEngine([]string{engine}), variableSizeNameMatch: match, replacement: " ", fullSpace: model.TriEnabled, erdEnabled: true, sources: make(map[string]csvSourceResult),
		readErrors: make(map[string]error), readErrorsReported: make(map[string]bool), logicalErrors: make(map[string]*runtimelex.Error), logicalErrorsReported: make(map[string]bool),
		ambiguousVariableSizes: make(map[string]bool), variableSizeLast: make(map[string]int),
	}
}

func variableSizeNameMatch(engine string, settings model.RuntimeSettings) model.NameMatch {
	switch engine {
	case "emuera-em":
		return model.NameMatchExact
	case "emuera-1824":
		switch settings.IgnoreCase {
		case model.TriEnabled:
			return model.NameMatchFold
		case model.TriDisabled:
			return model.NameMatchExact
		default:
			return model.NameMatchUnknown
		}
	default:
		return model.NameMatchUnknown
	}
}

func (r *csvSourceReader) markerMode() runtimelex.MarkerMode {
	switch r.engine {
	case "emuera-em":
		return runtimelex.MarkersModern
	case "emuera-1824":
		return runtimelex.MarkersLegacy
	case "common":
		return runtimelex.MarkersCommon
	default:
		return runtimelex.MarkersNone
	}
}

func (r *csvSourceReader) rows(source string, partial bool) []runtimelex.Line {
	return r.rowsWithMode(source, partial, r.markerMode())
}

func (r *csvSourceReader) rowsWithMode(source string, partial bool, markers runtimelex.MarkerMode) []runtimelex.Line {
	fullSpace := runtimelex.FullSpaceEnabled
	if r.fullSpace == model.TriDisabled {
		fullSpace = runtimelex.FullSpaceDisabled
	}
	result := runtimelex.Lines(source, runtimelex.Policy{
		Replacement: r.replacement, ReplacementKnown: true, FullSpace: fullSpace,
		Markers: markers, Debug: r.debug,
	})
	if !partial && !result.Complete {
		return nil
	}
	return result.Rows
}

func (r *csvSourceReader) source(path string) csvSourceResult {
	if result, ok := r.sources[path]; ok {
		return result
	}
	result := csvSourceResult{}
	contents, err := readRegularFile(path)
	if err != nil {
		result.readErr = err
		if !os.IsNotExist(err) || func() bool {
			_, statErr := os.Lstat(path)
			return statErr == nil
		}() {
			r.readErrors[path] = err
		}
	} else {
		decoded, decodeErr := decodeRuntimeSourceDetailed(contents, r.engine)
		result.source, result.ambiguous, result.decodeErr = decoded.text, decoded.ambiguous, decodeErr
		fullSpace := runtimelex.FullSpaceEnabled
		if r.fullSpace == model.TriDisabled {
			fullSpace = runtimelex.FullSpaceDisabled
		}
		logical := runtimelex.Lines(result.source, runtimelex.Policy{Replacement: r.replacement, ReplacementKnown: true, FullSpace: fullSpace, Markers: r.markerMode(), Debug: r.debug})
		result.logicalComplete = logical.Complete
		result.logicalError = logical.Error
		result.logicalAmbiguous = r.replacementAmbiguous || r.fullSpace == model.TriUnknown || logical.Ambiguous
		if logical.Error != nil {
			r.logicalErrors[path] = logical.Error
		}
		result.found = result.decodeErr == nil && !result.ambiguous && result.logicalComplete
	}
	r.sources[path] = result
	return result
}

func (r *csvSourceReader) reportReadError(path string, err error, add func(string, int, string, string)) {
	if err == nil || os.IsNotExist(err) && r.readErrors[path] == nil {
		return
	}
	if _, exists := r.readErrors[path]; !exists {
		r.readErrors[path] = err
	}
	if add == nil || r.readErrorsReported[path] {
		return
	}
	add(path, 1, "ERA000", err.Error())
	r.readErrorsReported[path] = true
}

func (r *csvSourceReader) reportPendingReadErrors(add func(string, int, string, string)) {
	paths := make([]string, 0, len(r.readErrors))
	for path := range r.readErrors {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		r.reportReadError(path, r.readErrors[path], add)
	}
	paths = paths[:0]
	for path := range r.logicalErrors {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if add == nil || r.logicalErrorsReported[path] {
			continue
		}
		issue := r.logicalErrors[path]
		add(path, issue.Line, "ERA159", issue.Message)
		r.logicalErrorsReported[path] = true
	}
}

func (r *csvSourceReader) discardLogicalError(path string) {
	delete(r.logicalErrors, path)
	delete(r.logicalErrorsReported, path)
}

func loadVariableSizes(root string, add csvIssue, engines ...string) map[string][]int {
	return loadVariableSizesWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func loadVariableSizesWithReader(root string, add csvIssue, reader *csvSourceReader) map[string][]int {
	reader.variableSizeLoaded = true
	reader.strCSVSize = []int{20000}
	out := map[string][]int{}
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		return out
	}
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(dir, "VariableSize.csv")
	if err != nil {
		reader.reportReadError(dir, err, add)
		markAllVariableSizesAmbiguous(reader)
		return out
	}
	if ambiguous {
		for _, path := range paths {
			decoded := reader.source(path)
			delete(reader.readErrors, path)
			reader.discardLogicalError(path)
			if decoded.readErr != nil || decoded.decodeErr != nil || decoded.ambiguous || !decoded.logicalComplete {
				markAllVariableSizesAmbiguous(reader)
			} else {
				markAmbiguousVariableSizesWithReader(decoded.source, reader)
			}
		}
		return out
	}
	if len(paths) == 0 {
		return out
	}
	path := paths[0]
	if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
		return out
	}
	decoded := reader.source(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		markAllVariableSizesAmbiguous(reader)
		return out
	}
	if decoded.decodeErr != nil {
		add(path, 1, "ERA140", "cannot decode VariableSize.csv")
		markAllVariableSizesAmbiguous(reader)
		return out
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		markAmbiguousVariableSizesWithReader(decoded.source, reader)
		return out
	}
	for _, row := range reader.rows(decoded.source, true) {
		n, line := row.StartLine, row.Text
		if runtimeCSVLinePrefixAmbiguous(line, reader.fullSpace) {
			markAmbiguousVariableSizeRow(line, reader)
			continue
		}
		loadVariableSizeRowWithReader(out, path, n, line, add, reader)
	}
	if decoded.logicalComplete {
		reconcileVariableSizes(out, reader, path, add)
	} else {
		reader.variableSizeAborted = true
		retainVariableSizePrefix(out, reader)
	}
	return out
}

func markAllVariableSizesAmbiguous(reader *csvSourceReader) {
	for name := range frozenVariableSizeSpecs {
		reader.ambiguousVariableSizes[name] = true
	}
}

func retainVariableSizePrefix(sizes map[string][]int, reader *csvSourceReader) {
	if reader.ambiguousVariableSizes["ITEMPRICE"] || reader.ambiguousVariableSizes["ITEMNAME"] {
		reader.ambiguousVariableSizes["ITEMPRICE"] = true
		reader.ambiguousVariableSizes["ITEMNAME"] = true
	} else if reader.variableSizeLast["ITEMPRICE"] > reader.variableSizeLast["ITEMNAME"] {
		sizes["ITEMNAME"] = append([]int(nil), sizes["ITEMPRICE"]...)
	} else if reader.variableSizeLast["ITEMNAME"] > 0 {
		sizes["ITEMPRICE"] = append([]int(nil), sizes["ITEMNAME"]...)
	}
	for name, dimensions := range map[string][]int{
		"ABL": {100}, "TALENT": {1000}, "EXP": {100}, "MARK": {100}, "BASE": {100},
		"SOURCE": {100}, "EX": {100}, "EQUIP": {100}, "TEQUIP": {100}, "FLAG": {10000},
		"TFLAG": {1000}, "CFLAG": {1000}, "TCVAR": {100}, "CSTR": {100}, "STAIN": {100},
		"STR": {20000}, "TSTR": {100}, "SAVESTR": {100}, "GLOBAL": {1000}, "GLOBALS": {100},
		"DAY": {1000}, "TIME": {1000}, "MONEY": {1000}, "PALAM": {100}, "JUEL": {200},
		"CDFLAG": {1, 1}, "ITEMPRICE": {1000},
	} {
		if _, ok := sizes[name]; !ok {
			sizes[name] = dimensions
		}
	}
	for variable, size := range defaultCSVNameSizes {
		name := variable + "NAME"
		switch variable {
		case "CDFLAG1", "CDFLAG2":
			name = "CDFLAGNAME" + variable[len(variable)-1:]
		case "STRNAME", "DAYNAME", "TIMENAME", "MONEYNAME":
			continue
		}
		if _, available, _ := lookupVariableSizeSpec(name, reader.engine); !available {
			continue
		}
		if _, ok := sizes[name]; !ok {
			sizes[name] = []int{size}
		}
	}
}

func markAmbiguousVariableSizesWithReader(source string, reader *csvSourceReader) {
	rows := reader.rows(source, true)
	if reader.markerMode() == runtimelex.MarkersCommon {
		rows = append(rows, reader.rowsWithMode(source, true, runtimelex.MarkersModern)...)
	}
	for _, row := range rows {
		line := row.Text
		if runtimeCSVLinePrefixAmbiguous(line, reader.fullSpace) {
			markAmbiguousVariableSizeRow(line, reader)
			continue
		}
		line = trimRuntimeCSVLinePrefix(csvPhysicalLine(line), reader.fullSpace != model.TriDisabled)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			continue
		}
		name, ambiguous := variableSizeNameKey(fields[0], reader)
		if ambiguous {
			reader.ambiguousVariableSizes[name] = true
			continue
		}
		if _, _, known := lookupVariableSizeSpec(name, reader.engine); known {
			reader.ambiguousVariableSizes[name] = true
		}
	}
}

func markAmbiguousVariableSizeRow(source string, reader *csvSourceReader) {
	fields := strings.Split(strings.TrimLeft(csvPhysicalLine(source), " \t"), ",")
	if len(fields) < 2 {
		return
	}
	name, ambiguous := variableSizeNameKey(fields[0], reader)
	if ambiguous {
		reader.ambiguousVariableSizes[name] = true
		return
	}
	if _, _, known := lookupVariableSizeSpec(name, reader.engine); known {
		reader.ambiguousVariableSizes[name] = true
	}
}

func loadVariableSizeRow(out map[string][]int, path string, line int, source string, add csvIssue, engine string) {
	loadVariableSizeRowWithPolicy(out, path, line, source, add, engine, model.TriEnabled)
}

func loadVariableSizeRowWithReader(out map[string][]int, path string, line int, source string, add csvIssue, reader *csvSourceReader) {
	physical := trimRuntimeCSVLinePrefix(csvPhysicalLine(source), reader.fullSpace != model.TriDisabled)
	fields := strings.Split(physical, ",")
	if len(fields) < 2 || strings.TrimSpace(fields[0]) == "" {
		loadVariableSizeRowWithPolicy(out, path, line, source, add, reader.engine, reader.fullSpace)
		return
	}
	name, ambiguous := variableSizeNameKey(fields[0], reader)
	if ambiguous {
		reader.ambiguousVariableSizes[name] = true
		return
	}
	if name == "" {
		canonical := csvKey(fields[0])
		if reader.variableSizeNameMatch == model.NameMatchExact {
			if _, known := frozenVariableSizeSpecs[canonical]; known {
				add(path, line, "ERA140", fmt.Sprintf("VariableSize.csv variable %q is not a resizable array", strings.TrimSpace(fields[0])))
				return
			}
		}
		loadVariableSizeRowWithPolicy(out, path, line, source, add, reader.engine, reader.fullSpace)
		return
	}
	fields[0] = name
	if loadVariableSizeRowWithPolicy(out, path, line, strings.Join(fields, ","), add, reader.engine, reader.fullSpace) {
		reader.variableSizeOrder++
		reader.variableSizeLast[name] = reader.variableSizeOrder
		if name == "STR" {
			reader.strCSVSize = append([]int(nil), out[name]...)
		}
	}
}

func loadVariableSizeRowWithPolicy(out map[string][]int, path string, line int, source string, add csvIssue, engine string, fullSpace model.TriState) bool {
	source = trimRuntimeCSVLinePrefix(csvPhysicalLine(source), fullSpace != model.TriDisabled)
	if source == "" || strings.HasPrefix(source, ";") {
		return false
	}
	fields := strings.Split(source, ",")
	if len(fields) < 2 || strings.TrimSpace(fields[0]) == "" {
		add(path, line, "ERA140", "malformed VariableSize.csv row")
		return false
	}
	name := csvKey(fields[0])
	spec, available, known := lookupVariableSizeSpec(name, engine)
	if !known {
		add(path, line, "ERA140", fmt.Sprintf("VariableSize.csv variable %q is not a resizable array", strings.TrimSpace(fields[0])))
		return false
	}
	if !available {
		return false
	}
	if !spec.resizable {
		add(path, line, "ERA140", fmt.Sprintf("VariableSize.csv variable %q cannot be resized", strings.TrimSpace(fields[0])))
		return false
	}
	first, err := parseRuntimeInt(fields[1])
	if err != nil {
		add(path, line, "ERA140", "VariableSize.csv sizes must be integers")
		return false
	}
	if first < 0 {
		canForbid, knownForbid := variableSizeCanForbid(spec, engine)
		if !knownForbid {
			out[name] = nil
			return true
		}
		if !canForbid {
			add(path, line, "ERA140", fmt.Sprintf("VariableSize.csv variable %q cannot be disabled", strings.TrimSpace(fields[0])))
			return false
		}
		if _, exists := out[name]; exists {
			add(path, line, "ERA141", fmt.Sprintf("duplicate VariableSize.csv entry %q", strings.TrimSpace(fields[0])))
		}
		out[name] = []int{0}
		return true
	}
	if first == 0 {
		add(path, line, "ERA140", "VariableSize.csv sizes must be positive integers")
		return false
	}
	sizes, valid := variableSizeDimensions(fields[1:], spec)
	if !valid {
		add(path, line, "ERA140", "VariableSize.csv sizes do not match the runtime array limits")
		return false
	}
	if _, exists := out[name]; exists {
		add(path, line, "ERA141", fmt.Sprintf("duplicate VariableSize.csv entry %q", strings.TrimSpace(fields[0])))
	}
	out[name] = sizes
	return true
}

func variableSizeDimensions(fields []string, spec variableSizeSpec) ([]int, bool) {
	if len(fields) < spec.rank {
		return nil, false
	}
	sizes := make([]int, spec.rank)
	product := int64(1)
	for index := range sizes {
		size, err := parseRuntimeInt64(fields[index], false, 32)
		if err != nil || size < int64(spec.min) || size > int64(spec.max) {
			return nil, false
		}
		sizes[index] = int(size)
		product *= size
		if product > spec.productMax {
			return nil, false
		}
	}
	return sizes, true
}

func variableSizeNameKey(value string, reader *csvSourceReader) (string, bool) {
	value = strings.TrimSpace(value)
	if reader == nil {
		return csvKey(value), false
	}
	if reader.variableSizeNameMatch == model.NameMatchExact {
		if _, ok := frozenVariableSizeSpecs[value]; ok {
			return value, false
		}
		return "", false
	}
	canonical := csvKey(value)
	if reader.variableSizeNameMatch == model.NameMatchFold {
		_, known := frozenVariableSizeSpecs[canonical]
		return canonical, known && model.CultureAmbiguous(value)
	}
	if _, ok := frozenVariableSizeSpecs[value]; ok {
		return value, false
	}
	if _, ok := frozenVariableSizeSpecs[canonical]; ok {
		return canonical, true
	}
	return "", false
}

func reconcileVariableSizes(sizes map[string][]int, reader *csvSourceReader, path string, add csvIssue) {
	for _, pair := range [][2]string{
		{"ABL", "ABLNAME"}, {"TALENT", "TALENTNAME"}, {"EXP", "EXPNAME"},
		{"MARK", "MARKNAME"}, {"BASE", "BASENAME"},
		{"SOURCE", "SOURCENAME"}, {"EX", "EXNAME"}, {"EQUIP", "EQUIPNAME"},
		{"TEQUIP", "TEQUIPNAME"}, {"FLAG", "FLAGNAME"}, {"TFLAG", "TFLAGNAME"},
		{"CFLAG", "CFLAGNAME"}, {"TCVAR", "TCVARNAME"}, {"CSTR", "CSTRNAME"},
		{"STAIN", "STAINNAME"}, {"STR", "STRNAME"}, {"TSTR", "TSTRNAME"},
		{"SAVESTR", "SAVESTRNAME"}, {"GLOBAL", "GLOBALNAME"}, {"GLOBALS", "GLOBALSNAME"},
		{"DAY", "DAYNAME"}, {"TIME", "TIMENAME"}, {"MONEY", "MONEYNAME"},
	} {
		reconcileVariableSizePair(sizes, pair[0], pair[1], reader, false)
	}
	reconcilePalamSizes(sizes, reader)
	reconcileCDFLAGSizes(sizes, reader, path, add)
	reconcileVariableSizePair(sizes, "ITEMPRICE", "ITEMNAME", reader, true)
}

func reconcileCDFLAGSizes(sizes map[string][]int, reader *csvSourceReader, path string, add csvIssue) {
	const productMax int64 = 1000000
	main, mainChanged := sizes["CDFLAG"]
	name1, name1Changed := sizes["CDFLAGNAME1"]
	name2, name2Changed := sizes["CDFLAGNAME2"]
	if reader != nil && (reader.ambiguousVariableSizes["CDFLAG"] || reader.ambiguousVariableSizes["CDFLAGNAME1"] || reader.ambiguousVariableSizes["CDFLAGNAME2"]) {
		markCDFLAGUnknown(reader)
		return
	}
	if !mainChanged && !name1Changed && !name2Changed {
		return
	}
	main1, main2 := 1, 1
	if mainChanged {
		if len(main) == 1 {
			main1, main2 = main[0], main[0]
		} else {
			main1, main2 = main[0], main[1]
		}
	}
	name1Size, name2Size := 1, 1
	if name1Changed {
		name1Size = name1[0]
	}
	if name2Changed {
		name2Size = name2[0]
	}
	fail := func(message string) {
		delete(sizes, "CDFLAG")
		delete(sizes, "CDFLAGNAME1")
		delete(sizes, "CDFLAGNAME2")
		if reader != nil {
			markCDFLAGUnknown(reader)
		}
		if add != nil {
			add(path, 1, "ERA140", message)
		}
	}
	if mainChanged && (name1Changed || name2Changed) {
		if main1 != name1Size || main2 != name2Size {
			fail("VariableSize.csv CDFLAG dimensions do not match CDFLAGNAME1 and CDFLAGNAME2")
		}
		return
	}
	if name1Changed || name2Changed {
		if int64(name1Size)*int64(name2Size) > productMax {
			fail("VariableSize.csv CDFLAG name dimensions exceed the runtime product limit")
			return
		}
		sizes["CDFLAG"] = []int{name1Size, name2Size}
		return
	}
	if mainChanged {
		sizes["CDFLAGNAME1"] = []int{main1}
		sizes["CDFLAGNAME2"] = []int{main2}
	}
}

func markCDFLAGUnknown(reader *csvSourceReader) {
	if reader == nil {
		return
	}
	reader.ambiguousVariableSizes["CDFLAG"] = true
	reader.ambiguousVariableSizes["CDFLAGNAME1"] = true
	reader.ambiguousVariableSizes["CDFLAGNAME2"] = true
}

func reconcilePalamSizes(sizes map[string][]int, reader *csvSourceReader) {
	const palamDefault, juelDefault, nameDefault = 100, 200, 200
	if reader != nil {
		ambiguous := reader.ambiguousVariableSizes["PALAM"] || reader.ambiguousVariableSizes["JUEL"] || reader.ambiguousVariableSizes["PALAMNAME"]
		if ambiguous {
			reader.ambiguousVariableSizes["PALAM"] = true
			reader.ambiguousVariableSizes["JUEL"] = true
			reader.ambiguousVariableSizes["PALAMNAME"] = true
			return
		}
	}
	_, palamChanged := sizes["PALAM"]
	_, juelChanged := sizes["JUEL"]
	_, nameChanged := sizes["PALAMNAME"]
	if !palamChanged && !juelChanged && !nameChanged {
		return
	}
	palam, juel, name := palamDefault, juelDefault, nameDefault
	if palamChanged {
		palam = sizes["PALAM"][0]
	}
	if juelChanged {
		juel = sizes["JUEL"][0]
	}
	if nameChanged {
		name = sizes["PALAMNAME"][0]
	}
	if palamChanged || juelChanged {
		palamJuelMax := max(palam, juel)
		if nameChanged {
			if name != palamJuelMax {
				name = max(name, palamJuelMax)
				if palam == palamJuelMax {
					palam = name
				}
				if juel == palamJuelMax {
					juel = name
				}
			}
		} else {
			name = palamJuelMax
		}
	} else {
		palam = name
		if name < juel {
			name = juel
		}
	}
	if palamChanged || (!juelChanged && nameChanged) || palam != palamDefault {
		sizes["PALAM"] = []int{palam}
	}
	if juelChanged || juel != juelDefault {
		sizes["JUEL"] = []int{juel}
	}
	if palamChanged || juelChanged || nameChanged {
		sizes["PALAMNAME"] = []int{name}
	}
}

func reconcileVariableSizePair(sizes map[string][]int, left, right string, reader *csvSourceReader, lastWins bool) {
	if reader != nil && (reader.ambiguousVariableSizes[left] || reader.ambiguousVariableSizes[right]) {
		reader.ambiguousVariableSizes[left] = true
		reader.ambiguousVariableSizes[right] = true
		return
	}
	leftSize, leftOK := sizes[left]
	rightSize, rightOK := sizes[right]
	if !leftOK && !rightOK {
		return
	}
	var selected []int
	switch {
	case leftOK && !rightOK:
		selected = leftSize
	case !leftOK && rightOK:
		selected = rightSize
	case lastWins && reader != nil && reader.variableSizeLast[left] > reader.variableSizeLast[right]:
		selected = leftSize
	case lastWins:
		selected = rightSize
	case len(leftSize) == len(rightSize):
		selected = append([]int(nil), leftSize...)
		for index := range selected {
			if rightSize[index] > selected[index] {
				selected[index] = rightSize[index]
			}
		}
	default:
		return
	}
	selected = append([]int(nil), selected...)
	sizes[left] = append([]int(nil), selected...)
	sizes[right] = append([]int(nil), selected...)
}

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
		return table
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
			} else {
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

func checkReplaceCSV(root string, add csvIssue, engines ...string) {
	checkReplaceCSVWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func checkReplaceCSVWithReader(root string, add csvIssue, reader *csvSourceReader) {
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		return
	}
	paths, err := caseInsensitivePaths(dir, "_Replace.csv")
	if err != nil {
		reader.reportReadError(dir, err, add)
		return
	}
	if len(paths) != 1 {
		return
	}
	path := paths[0]
	decoded := reader.source(path)
	reader.discardLogicalError(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if decoded.decodeErr != nil {
		add(path, 1, "ERA150", "cannot decode _Replace.csv")
		return
	}
	if decoded.ambiguous {
		return
	}
}

func stripCSVComment(source string) string {
	quoted := false
	for i, current := range source {
		if current == '"' {
			quoted = !quoted
		} else if current == ';' && !quoted {
			return source[:i]
		}
	}
	return source
}

func csvPhysicalLine(source string) string {
	return strings.TrimSuffix(source, "\r")
}

func trimRuntimeCSVLinePrefix(source string, fullSpace bool) string {
	for {
		trimmed := strings.TrimLeft(source, " \t")
		if fullSpace {
			trimmed = strings.TrimLeft(trimmed, "　")
		}
		if trimmed == source {
			return source
		}
		source = trimmed
	}
}

func runtimeCSVLinePrefixAmbiguous(source string, fullSpace model.TriState) bool {
	if fullSpace != model.TriUnknown {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(csvPhysicalLine(source), " \t"), "　")
}

func parseRuntimeInt(source string) (int, error) {
	value, err := parseRuntimeInt64(source, false, 32)
	return int(value), err
}

func parseRuntimeInt64(source string, trimTrailingUnicode bool, bitSize int) (int64, error) {
	if trimTrailingUnicode {
		source = strings.TrimRightFunc(source, unicode.IsSpace)
	}
	source = strings.Trim(source, " \t\r\n\v\f")
	return strconv.ParseInt(source, 10, bitSize)
}

func csvLiteralIndex(source string) (string, int, bool) {
	at := strings.LastIndexByte(source, ':')
	if at < 1 {
		return "", 0, false
	}
	index, err := strconv.Atoi(strings.TrimSpace(source[at+1:]))
	return strings.TrimSpace(source[:at]), index, err == nil
}

func csvKey(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }
