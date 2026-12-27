package frontend

import (
	"fmt"
	"maps"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type Request struct {
	macroTypes                       *macroAssignmentTypes
	Root                             string
	Engine                           string
	Encoding                         string
	Runtime                          RuntimeConfig
	Rename                           model.RenameTable
	ReservedMacroNames               map[string]bool
	Excludes                         []string
	Defines                          map[string]bool
	Builtins                         map[string]bool
	TypedOperands                    map[string]bool
	FlowTypedOperands                map[string]bool
	ExpressionPolicies               map[string]model.ExpressionPolicy
	Debug                            bool
	CollectInputs                    bool
	CaptureProjections               bool
	assumptions                      map[string]bool
	inventoryOnly                    bool
	continuationReplacementAmbiguous bool
	syntaxPolicyAmbiguous            bool
	renameAmbiguous                  bool
	renamePartialSafe                bool
	renameAmbiguousTargets           map[string]bool
	renameAlternatives               []model.RenameTable
	renameUnknownTargets             bool
	renameLabelLines                 map[string]map[uint32]string
	definedMacros                    map[string]bool
	headerDefineLocations            map[string]model.Location
	incompleteHeaders                map[string]bool
	agreedDecodedDefines             map[string]map[string]string
	sourceOrder                      sourceOrderResult
}

type Result struct {
	EncodingAmbiguities     int
	projection              *projectionContext
	Project                 model.Project
	Candidates              []model.DiagnosticCandidate
	Suppressions            []model.SuppressionAuditRecord
	Runtime                 RuntimeConfig
	IncompleteAuxiliaryData bool
	Inputs                  []string
	inputDirectories        []string
	inputCollisions         map[string]bool
	inputOpaque             map[string]bool
	inputUserTableUnknown   bool
	inputUserTables         []ProfileUserTableUncertainty
}

func Load(request Request) (Result, error) { return Analyze(request) }

func Analyze(request Request) (Result, error) {
	request.Engine = runtimeEngine([]string{request.Engine})
	encodingAmbiguities := make(map[string]bool)
	runtimeFacts, err := loadRuntimeConfigFactsTracked(request.Root, request.Engine, request.Encoding, encodingAmbiguities)
	if err != nil {
		return Result{}, err
	}
	request.Runtime = runtimeFacts.RuntimeConfig
	request.continuationReplacementAmbiguous = runtimeFacts.continuationReplacementAmbiguous
	request.syntaxPolicyAmbiguous = runtimeFacts.syntaxPolicyAmbiguous
	discovery, err := discoverSourcesWithDirectories(request.Root, request.Excludes, runtimeFacts.searchSubdirectories, runtimeFacts.sortWithFilename, request.inventoryOnly, request.Engine)
	if err != nil {
		return Result{}, err
	}
	files := discovery.files
	request.sourceOrder = discovery.order
	result := Result{Runtime: runtimeFacts.RuntimeConfig}
	for _, issue := range discovery.issues {
		message := issue.err.Error()
		if issue.path != "" && !strings.Contains(message, issue.path) {
			message = fmt.Sprintf("%s: %s", issue.path, message)
		}
		result.Candidates = append(result.Candidates, candidate(issue.path, "ERA000", message))
	}
	csvReader := newCSVSourceReader(request.Engine, request.Encoding)
	csvReader.ambiguousSources = encodingAmbiguities
	csvReader.debug = request.Debug
	csvReader.variableSizeNameMatch = variableSizeNameMatch(request.Engine, request.Runtime)
	csvReader.fullSpace = request.Runtime.SystemAllowFullSpace
	csvReader.replacement = request.Runtime.ReplaceContinuationBR
	csvReader.replacementAmbiguous = request.continuationReplacementAmbiguous
	add := func(path string, line int, code, message string) {
		result.IncompleteAuxiliaryData = result.IncompleteAuxiliaryData || code == "ERA000"
		result.Candidates = append(result.Candidates, model.DiagnosticCandidate{At: model.Location{File: path, Line: line, Column: 1}, Code: code, Message: message})
	}
	rename := model.RenameTable{}
	if request.Runtime.UseRenameFile != model.TriDisabled {
		renamePath, ambiguous := renameCSVPathStateWithReader(request.Root, csvReader, add)
		request.renameAmbiguous = ambiguous
		if renamePath != "" && !ambiguous {
			decoded := csvReader.source(renamePath)
			request.renameAmbiguous = decoded.ambiguous || decoded.logicalAmbiguous || decoded.decodeErr != nil || decoded.readErr != nil
			if !request.renameAmbiguous && request.Engine == "common" {
				for _, line := range runtimeSourceLines(decoded.source) {
					legacyValue, legacyAlias, legacyOK := renameRow(line, "emuera-1824")
					modernValue, modernAlias, modernOK := renameRow(line, "emuera-em")
					if legacyOK != modernOK || legacyOK && (legacyValue != modernValue || legacyAlias != modernAlias) {
						request.renameAmbiguous = true
						break
					}
				}
				if request.renameAmbiguous {
					request.renameAmbiguousTargets = renameSourceTargets(decoded.source)
				}
			}
		}
		if request.renameAmbiguous {
			if ambiguous {
				request.renameAmbiguousTargets = loadAmbiguousRenameTargets(request.Root, csvReader, request.Engine)
			}
		}
		if renamePath == "" && !ambiguous && len(csvReader.readErrors) == 0 {
			if request.Runtime.UseRenameFile == model.TriEnabled {
				if _, gameRoot, scanErr := sourceScanRootInfo(request.Root); scanErr == nil && gameRoot {
					result.Candidates = append(result.Candidates, candidate(filepath.Join(request.Root, "CSV", "_Rename.csv"), "ERA142", "_Rename.csv is enabled but missing"))
				}
			}
		} else {
			if request.Runtime.UseRenameFile == model.TriUnknown {
				request.renameAmbiguous = true
				rename = loadRenameTableWithReader(request.Root, nil, newCSVSourceReader(request.Engine, request.Encoding))
			} else {
				rename = loadRenameTableWithReader(request.Root, add, csvReader)
			}
			if request.renameAmbiguous && len(request.renameAmbiguousTargets) == 0 {
				request.renameAmbiguousTargets = renameTableTargets(rename)
			}
		}
	}
	if request.renameAmbiguous {
		if alternatives, ok := renameAlternatives(request.Root, request.Engine, request.Runtime.UseRenameFile, request.Encoding); ok {
			request.renameAlternatives = alternatives
			request.renamePartialSafe = true
			rename = commonRenameTable(alternatives)
			request.renameAmbiguous = false
			for _, alternative := range alternatives {
				if !maps.Equal(alternative.Entries, rename.Entries) {
					request.renameAmbiguous = true
					break
				}
			}
			if request.Engine == "emuera-1824" {
				if !request.renameAmbiguous {
					rename = alternatives[0]
				}
			}
		}
	}
	if len(request.renameAmbiguousTargets) != 0 {
		targets := make(map[string]bool, len(request.renameAmbiguousTargets))
		for target := range request.renameAmbiguousTargets {
			targets[renameFold(target)] = true
		}
		request.renameAmbiguousTargets = targets
	}
	sources := make([]model.SourceFile, 0, len(files))
	collisions, opaque := sourcePreloadCollisions(files, discovery.excludedPaths, request.Root, request.Engine)
	if request.inventoryOnly {
		result.inputCollisions, result.inputOpaque = collisions, opaque
	}
	incompleteHeaders := map[string]bool{}
	failedCollisionKeys := map[string]bool{}
	for _, path := range files {
		if request.inventoryOnly {
			continue
		}
		if opaque[path] && strings.EqualFold(filepath.Ext(path), ".erh") {
			incompleteHeaders[path] = true
		}
		contents, readErr := readRegularFile(path)
		if readErr != nil {
			if collisions[path] {
				failedCollisionKeys[preloadPathFold(filepath.Clean(path))] = true
			}
			if strings.EqualFold(filepath.Ext(path), ".erh") {
				incompleteHeaders[path] = true
			}
			result.Candidates = append(result.Candidates, candidate(path, "ERA000", readErr.Error()))
			continue
		}
		decoded, decodeErr := decodeScript(contents, request.Engine, request.Encoding)
		if decodeErr != nil {
			if collisions[path] {
				failedCollisionKeys[preloadPathFold(filepath.Clean(path))] = true
			}
			if strings.EqualFold(filepath.Ext(path), ".erh") {
				incompleteHeaders[path] = true
			}
			result.Candidates = append(result.Candidates, candidate(path, "ERA001", decodeErr.Error()))
			continue
		}
		if decoded.ambiguous {
			encodingAmbiguities[filepath.Clean(path)] = true
		}
		if decoded.commentIssue != nil {
			result.Candidates = append(result.Candidates, candidate(path, "ERA001", decoded.commentIssue.Error()))
		}
		var uncertainLines map[uint32]bool
		if decoded.ambiguous {
			allSafe := true
			for _, alt := range decoded.alternates {
				if equivalentDecodedSource(decoded.text, alt) {
					continue
				}
				if strings.EqualFold(filepath.Ext(path), ".erb") {
					diff := decodedLocalDifferences(decoded.text, alt)
					if diff != nil {
						if uncertainLines == nil {
							uncertainLines = make(map[uint32]bool)
						}
						for line := range diff {
							uncertainLines[line] = true
						}
						continue
					}
				}
				allSafe = false
			}
			if allSafe {
				decoded.ambiguous = false
			}
		}
		if decoded.ambiguous && strings.EqualFold(filepath.Ext(path), ".erh") {
			defines := agreedDecodedDefines(decoded.text, decoded.alternates[0])
			for _, alt := range decoded.alternates[1:] {
				common := agreedDecodedDefines(decoded.text, alt)
				for name, value := range defines {
					if v, ok := common[name]; !ok || v != value {
						delete(defines, name)
					}
				}
			}
			if len(defines) != 0 {
				if request.agreedDecodedDefines == nil {
					request.agreedDecodedDefines = make(map[string]map[string]string)
				}
				request.agreedDecodedDefines[path] = defines
			}
		}

		var uncertainNames map[uint32][]string
		if !decoded.ambiguous && len(uncertainLines) != 0 {
			for i, text := range append([]string{decoded.text}, decoded.alternates...) {
				var line uint32
				for row := range strings.SplitSeq(text, "\n") {
					line++
					if !uncertainLines[line] {
						continue
					}
					if name, _, ok := simpleFunctionHeader(row); ok && (i == 0 || len(uncertainNames[line]) == i) {
						if uncertainNames == nil {
							uncertainNames = make(map[uint32][]string)
						}
						uncertainNames[line] = append(uncertainNames[line], name)
					} else {
						delete(uncertainNames, line)
					}
				}
			}
		}
		encodings := make([]string, len(decoded.encodings))
		for i, encoding := range decoded.encodings {
			encodings[i] = string(encoding)
		}
		id := model.FileID(len(sources) + 1)
		sources = append(sources, model.SourceFile{
			ID: id, Path: path, Text: decoded.text, Encoding: string(decoded.encoding), PossibleEncodings: encodings,
			DecodingAmbiguous: decoded.ambiguous, DecodingUncertainLines: uncertainLines, DecodingFunctionNames: uncertainNames, SourceSetAmbiguous: discovery.optionalSources[path] || discovery.incomplete || collisions[path], LoaderEffectsOpaque: opaque[path],
		})
	}
	if len(failedCollisionKeys) != 0 {
		for i := range sources {
			source := &sources[i]
			if failedCollisionKeys[preloadPathFold(filepath.Clean(source.Path))] {
				source.LoaderEffectsOpaque = true
				if strings.EqualFold(filepath.Ext(source.Path), ".erh") {
					incompleteHeaders[source.Path] = true
				}
			}
		}
	}
	clearEquivalentPreloadCollisions(sources, collisions, opaque, discovery.optionalSources, discovery.incomplete)
	if (request.Engine == "common" || request.Engine == "emuera-1824") && request.renameAmbiguous && request.renamePartialSafe {
		for _, source := range sources {
			for _, alternative := range request.renameAlternatives {
				if !renameSourceIndependent(source.Text, alternative) {
					request.renamePartialSafe = false
					break
				}
			}
			if !request.renamePartialSafe {
				break
			}
		}
	}
	if !request.renameAmbiguous && len(rename.Entries) != 0 && (request.Engine == "common" || len(request.renameAlternatives) > 1) {
		alternatives := request.renameAlternatives
		if len(alternatives) == 0 && request.Engine == "common" {
			legacy := rename
			legacy.Legacy = true
			alternatives = []model.RenameTable{rename, legacy}
		}
		for _, source := range sources {
			if renameAlternativesDiffer(source.Text, rename, alternatives) {
				request.renameAmbiguous = true
				request.renamePartialSafe = false
				request.renameAlternatives = alternatives
			}
			if request.renameAmbiguous {
				break
			}
		}
	}
	discovery.sourceSetAmbiguous = discovery.sourceSetAmbiguous || len(collisions) != 0
	result.Project = model.NewProject(files, sources).
		WithSourcesComplete(len(files) <= len(sources) && !discovery.incomplete).
		WithSourceSetAmbiguous(discovery.sourceSetAmbiguous || discovery.incomplete)
	request.incompleteHeaders = incompleteHeaders
	request.Rename = rename
	if !request.inventoryOnly {
		start := len(result.Candidates)
		if request.CaptureProjections {
			result.projection = &projectionContext{request: request, candidateStart: start}
		}
		result.Project, result.Candidates, result.Suppressions = preprocessProjectWithSuppressions(result.Project, request, result.Candidates)
		if result.projection != nil {
			result.projection.candidateEnd = len(result.Candidates)
		}
	}
	autoConvert := runtimeFacts.AutoConvertArguments != model.TriDisabled
	allowOmitted := runtimeFacts.AllowOmittedArguments != model.TriDisabled
	csvReader.erdEnabled = request.Runtime.UseERD == model.TriEnabled && request.Engine == "emuera-em"
	csvReader.deferUserTables = true
	variableSizes, aliases, csvCandidates, _ := loadCSVFactsWithReader(request.Root, request.Engine,
		request.Runtime.UseRenameFile == model.TriEnabled,
		request.Runtime.UseReplaceFile == model.TriEnabled, csvReader)
	forbidden := map[string]bool{}
	bounds := map[string][]int{}
	for name, dimensions := range variableSizes {
		if len(dimensions) == 1 && dimensions[0] == 0 {
			forbidden[name] = true
			continue
		}
		bounds[name] = append([]int(nil), dimensions...)
	}
	unknownVariableSizes := make(map[string]bool, len(csvReader.ambiguousVariableSizes))
	for name := range csvReader.ambiguousVariableSizes {
		unknownVariableSizes[name] = true
		delete(bounds, name)
		delete(forbidden, name)
	}
	if _, gameRoot, _ := sourceScanRootInfo(request.Root); !gameRoot {
		for _, name := range []string{"ABL", "EXP", "TALENT", "MARK", "BASE", "MAXBASE", "DOWNBASE", "PALAM", "JUEL", "GOTJUEL", "CUP", "CDOWN", "SOURCE", "EX", "NOWEX", "EQUIP", "TEQUIP", "CFLAG", "TCVAR", "CSTR", "STAIN", "RELATION"} {
			for _, variable := range []string{name, name + "NAME"} {
				if _, explicit := bounds[variable]; !explicit && !forbidden[variable] {
					unknownVariableSizes[variable] = true
				}
			}
		}
	}
	result.Candidates = append(result.Candidates, csvCandidates...)
	for _, issue := range csvCandidates {
		if issue.Code == "ERA000" {
			result.IncompleteAuxiliaryData = true
			break
		}
	}
	csvNames := loadCSVNameTablesWithReader(request.Root, variableSizes, nil, csvReader)
	csvReader.reportPendingReadErrors(add)
	erdEnabled := request.Engine == "emuera-em" && request.Runtime.UseERD != model.TriDisabled
	erdUncertain := erdEnabled && request.Runtime.UseERD == model.TriUnknown
	readError := func(path string, line int, code, message string) {
		if code == "ERA000" {
			for _, issue := range discovery.issues {
				if issue.err != nil && issue.err.Error() == message {
					return
				}
			}
		}
		if code == "ERA000" {
			add(path, line, code, message)
		}
	}
	erdReader := newCSVSourceReader(request.Engine, request.Encoding)
	erdReader.ambiguousSources = encodingAmbiguities
	erdReader.collectDirectories = request.inventoryOnly
	erdReader.debug, erdReader.fullSpace = request.Debug, request.Runtime.SystemAllowFullSpace
	erdReader.replacement, erdReader.replacementAmbiguous = request.Runtime.ReplaceContinuationBR, request.continuationReplacementAmbiguous
	erdReader.deferUserTables = true
	erdIssue := csvIssue(readError)
	if erdUncertain {
		erdIssue = nil
	}
	erdNames := loadERDNameTablesWithReader(request.Root, erdEnabled, request.Excludes, erdIssue, erdReader)
	for _, table := range loadERDCSVNameTablesWithReader(request.Root, erdEnabled, request.Excludes, erdIssue, erdReader).Tables {
		mergeNameTable(&erdNames, table, nil)
	}
	if erdUncertain {
		for key, table := range erdNames.Tables {
			table.SourceAmbiguous = true
			erdNames.Tables[key] = table
		}
		for i := range erdReader.userTableSources {
			source := &erdReader.userTableSources[i]
			source.PrimaryUnknown = true
			source.Table.SourceAmbiguous = true
		}
	}
	characterTemplates, characterCatalog := loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(request.Root, runtimeFacts.searchSubdirectories, csvReader, add, request.Runtime.IgnoreCase, request.Runtime.SystemAllowFullSpace, aliases, request.Engine)
	gameBaseDefaultChara := loadGameBaseDefaultCharacterEvidenceWithReader(request.Root, csvReader, add, request.Engine)
	csvReader.reportPendingReadErrors(add)
	result.Project = result.Project.WithLoaderFacts(model.LoaderFacts{
		Runtime: request.Runtime, SourceOrderAmbiguous: discovery.orderAmbiguous, RepeatedSources: discovery.repeatedSources, Debug: request.Debug, RenameTable: rename, CSVNameTables: csvNames, ERDNameTables: erdNames,
		Lazy: loadLazyManifestWithTracker(request.Root, request.Engine, model.NamePolicyForRuntime(request.Runtime), model.NamePolicyForRuntime(request.Runtime).Match(model.NameFunctions), true, request.Encoding, encodingAmbiguities), AutoConvertArguments: autoConvert,
		AllowOmittedArguments: allowOmitted, VariableSizes: variableSizes, Aliases: aliases, UserTableSources: erdReader.userTableSources, UserTableSourcesUnknown: erdReader.userTableUnknown,
		VariableSizeFacts: model.VariableSizeFacts{Bounds: bounds, Forbidden: forbidden, Unknown: unknownVariableSizes, Ambiguous: maps.Clone(csvReader.ambiguousVariableSizes)},
		SPCharacters:      runtimeFacts.spCharacters, SearchSubdirectories: runtimeFacts.searchSubdirectories,
		CharacterTemplates: characterTemplates, CharacterCatalog: characterCatalog, GameBaseDefaultChara: gameBaseDefaultChara,
	})
	result.Candidates = deduplicateReadErrors(result.Candidates)
	for _, reader := range []*csvSourceReader{csvReader, erdReader} {
		for path, source := range reader.sources {
			if len(source.alternates) != 0 {
				encodingAmbiguities[filepath.Clean(path)] = true
			}
			if source.decodeErr != nil {
				result.IncompleteAuxiliaryData = true
			}
		}
		if len(reader.logicalErrors) != 0 {
			result.IncompleteAuxiliaryData = true
		}
	}
	result.EncodingAmbiguities = len(encodingAmbiguities)
	if request.CollectInputs {
		result.Inputs = auditInputFiles(request.Root, files, csvReader, erdReader)
		if request.inventoryOnly {
			result.inputDirectories = append(discovery.directories, erdReader.directories...)
			result.inputUserTableUnknown = erdReader.userTableUnknown
			for _, source := range erdReader.userTableSources {
				if source.PrimaryExcluded || source.CompanionUnknown {
					result.inputUserTables = append(result.inputUserTables, ProfileUserTableUncertainty{
						Path: source.PrimaryPath, Variable: source.Key.Variable, Dimension: source.Key.Dimension,
						Explicit: source.Key.Explicit, ERD: source.ERD,
						PrimaryExcluded: source.PrimaryExcluded, CompanionUnknown: source.CompanionUnknown,
					})
				}
			}
		}
	}
	return result, nil
}

func renameAlternativesDiffer(source string, rename model.RenameTable, alternatives []model.RenameTable) bool {
	// Rename rows cannot contain newlines, so substitutions cannot cross lines.
	cursor := model.NewLineCursor(source)
	for {
		line, _, ok := cursor.Next()
		if !ok {
			return false
		}
		if !strings.Contains(line, "[[") || rename.Independent(line) {
			continue
		}
		first := alternatives[0].Apply(line)
		for _, alternative := range alternatives[1:] {
			if alternative.Apply(line) != first {
				return true
			}
		}
	}
}

func renameSourceIndependent(source string, rename model.RenameTable) bool {
	cursor := model.NewLineCursor(source)
	for {
		line, _, ok := cursor.Next()
		if !ok {
			return true
		}
		if strings.Contains(line, "[[") && !rename.Independent(line) {
			return false
		}
	}
}

func deduplicateReadErrors(candidates []model.DiagnosticCandidate) []model.DiagnosticCandidate {
	seen := make(map[model.DiagnosticCandidate]bool)
	out := candidates[:0]
	for _, issue := range candidates {
		if issue.Code == "ERA000" {
			if seen[issue] {
				continue
			}
			seen[issue] = true
		}
		out = append(out, issue)
	}
	return out
}

func renameAlternatives(root, engine string, enabled model.TriState, encodings ...string) ([]model.RenameTable, bool) {
	paths, _, missing, err := caseInsensitivePathsWithAbsence(projectDir(root), filepath.Join("CSV", "_Rename.csv"))
	if err != nil || len(paths) == 0 {
		return nil, false
	}
	engines := []string{engine}
	if engine == "common" {
		engines = []string{"emuera-em", "emuera-1824"}
	}
	var alternatives []model.RenameTable
	if enabled == model.TriUnknown || missing {
		alternatives = append(alternatives, model.RenameTable{Entries: map[string]string{}})
	}
	for _, path := range paths {
		contents, err := readRegularFile(path)
		if err != nil {
			return nil, false
		}
		for _, profile := range engines {
			decoded, err := decodeRuntimeSourceDetailed(contents, profile, encodings...)
			if err != nil {
				return nil, false
			}
			for _, text := range append([]string{decoded.text}, decoded.alternates...) {
				table := model.RenameTable{Entries: map[string]string{}, Source: path, Legacy: profile == "emuera-1824"}
				for _, line := range runtimeSourceLines(text) {
					if replacement, alias, ok := renameRow(line, profile); ok {
						if _, exists := table.Entries[alias]; !exists {
							table.Order = append(table.Order, alias)
						}
						table.Entries[alias] = replacement
					}
				}
				alternatives = append(alternatives, table)
			}
		}
	}
	return alternatives, len(alternatives) != 0
}

func commonRenameTable(alternatives []model.RenameTable) model.RenameTable {
	table := model.RenameTable{Entries: maps.Clone(alternatives[0].Entries), Source: alternatives[0].Source}
	for _, other := range alternatives[1:] {
		for alias, value := range table.Entries {
			if replacement, ok := other.Entries[alias]; !ok || replacement != value {
				delete(table.Entries, alias)
			}
		}
	}
	return table
}

func renameTableTargets(table model.RenameTable) map[string]bool {
	targets := make(map[string]bool, len(table.Entries))
	for _, replacement := range table.Entries {
		targets[replacement] = true
	}
	return targets
}

func renameSourceTargets(source string) map[string]bool {
	targets := map[string]bool{}
	for _, line := range runtimeSourceLines(source) {
		for _, engine := range []string{"emuera-1824", "emuera-em"} {
			if replacement, _, ok := renameRow(line, engine); ok {
				targets[replacement] = true
			}
		}
	}
	return targets
}

func loadAmbiguousRenameTargets(root string, reader *csvSourceReader, engine string) map[string]bool {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(projectDir(root), filepath.Join("CSV", "_Rename.csv"))
	if err != nil || !ambiguous {
		return nil
	}
	targets := map[string]bool{}
	for _, path := range paths {
		decoded := reader.source(path)
		reader.discardLogicalError(path)
		if decoded.readErr != nil || decoded.decodeErr != nil || decoded.ambiguous {
			continue
		}
		if engine == "common" {
			for target := range renameSourceTargets(decoded.source) {
				targets[target] = true
			}
			continue
		}
		for _, line := range runtimeSourceLines(decoded.source) {
			replacement, _, ok := renameRow(line, engine)
			if ok {
				targets[replacement] = true
			}
		}
	}
	return targets
}

func candidate(path, code, message string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{
		At:   model.Location{File: path, Line: 1, Column: 1},
		Code: code, Message: message,
	}
}
