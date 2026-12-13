package frontend

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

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
	if decoded.ambiguous {
		if merged, ok := variableSizeAlternatives(path, decoded, reader, add); ok {
			return merged
		}
		markAllVariableSizesAmbiguous(reader)
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		for _, source := range append([]string{decoded.source}, decoded.alternates...) {
			markAmbiguousVariableSizesWithReader(source, reader)
		}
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

// Evaluate complete decoded alternatives separately before applying defaults or
// paired-size rules. A row in one decoding can change the meaning of another.
func variableSizeAlternatives(path string, decoded csvSourceResult, reader *csvSourceReader, add csvIssue) (map[string][]int, bool) {
	type variant struct {
		sizes       map[string][]int
		uncertain   map[string]bool
		str         []int
		diagnostics []model.DiagnosticCandidate
	}
	if len(decoded.alternates) == 0 {
		return nil, false
	}
	var variants []variant
	for _, text := range append([]string{decoded.source}, decoded.alternates...) {
		clone, valid := reader.variantReader(path, text)
		if !valid {
			return nil, false
		}
		r := *clone
		r.ambiguousVariableSizes = make(map[string]bool)
		r.variableSizeLast = make(map[string]int)
		r.variableSizeOrder = 0
		r.variableSizeAborted = false
		r.strCSVSize = []int{20000}
		var issues []model.DiagnosticCandidate
		collect := func(path string, line int, code, message string) {
			issues = append(issues, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
		}
		space := runtimelex.FullSpaceEnabled
		if r.fullSpace == model.TriDisabled {
			space = runtimelex.FullSpaceDisabled
		}
		parsed := runtimelex.Lines(text, runtimelex.Policy{Replacement: r.replacement, ReplacementKnown: true, FullSpace: space, Markers: r.markerMode(), Debug: r.debug})
		if !parsed.Complete || parsed.Ambiguous {
			return nil, false
		}
		sizes := make(map[string][]int)
		for _, row := range parsed.Rows {
			if runtimeCSVLinePrefixAmbiguous(row.Text, r.fullSpace) {
				markAmbiguousVariableSizeRow(row.Text, &r)
				continue
			}
			loadVariableSizeRowWithReader(sizes, path, row.StartLine, row.Text, collect, &r)
		}
		reconcileVariableSizes(sizes, &r, path, collect)
		variants = append(variants, variant{sizes, r.ambiguousVariableSizes, r.strCSVSize, issues})
	}
	merged := make(map[string][]int)
	keys := make(map[string]bool)
	for _, v := range variants {
		for name := range v.sizes {
			keys[name] = true
		}
		for name := range v.uncertain {
			keys[name] = true
		}
	}
	for name := range keys {
		first, present := variants[0].sizes[name]
		agreed := !variants[0].uncertain[name]
		for _, v := range variants[1:] {
			other, ok := v.sizes[name]
			if v.uncertain[name] || present != ok || !slices.Equal(first, other) {
				agreed = false
				break
			}
		}
		if !agreed {
			reader.ambiguousVariableSizes[name] = true
			continue
		}
		if present {
			merged[name] = slices.Clone(first)
		}
	}
	for _, v := range variants[1:] {
		if !slices.Equal(variants[0].str, v.str) {
			reader.ambiguousVariableSizes["STR"] = true
			break
		}
	}
	reader.strCSVSize = slices.Clone(variants[0].str)
	// Emit only diagnostics produced by every decoding.
	for _, issue := range variants[0].diagnostics {
		common := true
		for _, v := range variants[1:] {
			if !slices.Contains(v.diagnostics, issue) {
				common = false
				break
			}
		}
		if common && add != nil {
			add(issue.At.File, issue.At.Line, issue.Code, issue.Message)
		}
	}
	return merged, true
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
