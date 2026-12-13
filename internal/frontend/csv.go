package frontend

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"sort"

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
	encoding               string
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
	ambiguousSources       map[string]bool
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
	alternates       []string
	source           string
	found            bool
	ambiguous        bool
	logicalComplete  bool
	logicalError     *runtimelex.Error
	logicalAmbiguous bool
	readErr          error
	decodeErr        error
}

func newCSVSourceReader(engine string, encodings ...string) *csvSourceReader {
	encoding := "auto"
	if len(encodings) > 0 && encodings[0] != "" {
		encoding = encodings[0]
	}
	match := model.NameMatchUnknown
	switch engine {
	case "emuera-em":
		match = model.NameMatchExact
	case "emuera-1824":
		match = model.NameMatchFold
	}
	return &csvSourceReader{
		encoding: encoding, engine: runtimeEngine([]string{engine}), variableSizeNameMatch: match, replacement: " ", fullSpace: model.TriEnabled, erdEnabled: true, sources: make(map[string]csvSourceResult),
		ambiguousSources: make(map[string]bool), readErrors: make(map[string]error), readErrorsReported: make(map[string]bool), logicalErrors: make(map[string]*runtimelex.Error), logicalErrorsReported: make(map[string]bool),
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
		decoded, decodeErr := decodeRuntimeSourceDetailed(contents, r.engine, r.encoding)
		result.source, result.ambiguous, result.decodeErr = decoded.text, decoded.ambiguous, decodeErr
		result.alternates = decoded.alternates
		if result.ambiguous {
			if r.ambiguousSources == nil {
				r.ambiguousSources = make(map[string]bool)
			}
			r.ambiguousSources[filepath.Clean(path)] = true
		}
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

// variantReader evaluates a complete decoding with isolated reader state.
func (r *csvSourceReader) variantReader(path, text string) (*csvSourceReader, bool) {
	space := runtimelex.FullSpaceEnabled
	if r.fullSpace == model.TriDisabled {
		space = runtimelex.FullSpaceDisabled
	}
	policy := runtimelex.Policy{Replacement: r.replacement, ReplacementKnown: true, FullSpace: space, Markers: r.markerMode(), Debug: r.debug}
	result := runtimelex.Lines(text, policy)
	if !result.Complete || result.Ambiguous {
		return nil, false
	}
	if r.fullSpace == model.TriUnknown {
		policy.FullSpace = runtimelex.FullSpaceDisabled
		alternate := runtimelex.Lines(text, policy)
		if !reflect.DeepEqual(result, alternate) {
			return nil, false
		}
	}
	if r.replacementAmbiguous {
		for _, row := range result.Rows {
			if row.StartLine != row.EndLine {
				return nil, false
			}
		}
	}
	copy := *r
	copy.sources = maps.Clone(r.sources)
	copy.sources[path] = csvSourceResult{source: text, found: true, logicalComplete: true}
	copy.readErrors = make(map[string]error)
	copy.readErrorsReported = make(map[string]bool)
	copy.logicalErrors = make(map[string]*runtimelex.Error)
	copy.logicalErrorsReported = make(map[string]bool)
	return &copy, true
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
