package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type characterTemplateKind uint8

const (
	characterTemplateNormal characterTemplateKind = iota
	characterTemplateSP
	characterTemplateUnknown
)

type characterTemplateRecord struct {
	id   int64
	kind characterTemplateKind
}

func loadCharacterTemplateFacts(root string, search model.TriState) model.CharacterTemplateFacts {
	facts, _ := loadCharacterTemplateCatalog(root, search)
	return facts
}

func loadCharacterTemplateCatalog(root string, search model.TriState, engines ...string) (model.CharacterTemplateFacts, model.CharacterCatalogEvidence) {
	return loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root, search, newCSVSourceReader(runtimeEngine(engines)), nil, model.TriEnabled, model.TriEnabled, nil, engines...)
}

func loadCharacterTemplateCatalogWithReaderAndPolicyAndRuntimePolicyAndAliases(root string, search model.TriState, reader *csvSourceReader, add func(string, int, string, string), ignoreCase, fullSpace model.TriState, aliases map[string]map[string]int, engines ...string) (model.CharacterTemplateFacts, model.CharacterCatalogEvidence) {
	root = projectDir(root)
	paths, complete := characterTemplatePathsWithReader(root, search, reader, add)
	proofComplete := complete
	definite := templateFactBuilder{}
	possible := templateFactBuilder{}
	evidence := make([]model.CharacterTemplateEvidence, 0, len(paths))
	var conditionalReader *csvSourceReader
	for _, candidate := range paths {
		candidateReader, candidateAdd := reader, add
		if candidate.conditional {
			// Optional candidates cannot publish errors into the shared reader.
			if conditionalReader == nil {
				conditionalReader = newCSVSourceReader(reader.engine, reader.encoding)
				conditionalReader.ambiguousSources = reader.ambiguousSources
				conditionalReader.debug = reader.debug
				conditionalReader.replacement = reader.replacement
				conditionalReader.replacementAmbiguous = reader.replacementAmbiguous
				conditionalReader.fullSpace = reader.fullSpace
			}
			if cached, exists := reader.sources[candidate.path]; exists {
				conditionalReader.sources[candidate.path] = cached
			}
			candidateReader, candidateAdd = conditionalReader, nil
		}
		decoded := candidateReader.source(candidate.path)
		if decoded.ambiguous && len(decoded.alternates) > 0 && decoded.readErr == nil && decoded.decodeErr == nil {
			proofComplete = false
			var records []characterTemplateRecord
			var common characterTemplateRecord
			commonOK, commonKind := true, true
			for i, text := range append([]string{decoded.source}, decoded.alternates...) {
				if _, valid := candidateReader.variantReader(candidate.path, text); !valid {
					commonOK = false
					complete = false
					break
				}
				parsed, runtime, runtimeOK := parseCharacterTemplatesWithAliasesAndPolicies(text, characterTemplateCaseMode(ignoreCase), characterTemplateFullSpaceMode(fullSpace), reader.replacement, reader.fullSpace, reader.markerMode(), reader.debug, aliases["CFLAG"], aliases != nil && characterCFLAGAliasesKnown(root, reader))
				records = append(records, parsed...)
				if !runtimeOK {
					commonOK = false
				} else if i == 0 {
					common = runtime
				} else if common.id != runtime.id {
					commonOK = false
				}
				if !runtimeOK || !characterTemplateKindMatches(parsed, runtime) || i > 0 && common.kind != runtime.kind {
					commonKind = false
				}
			}
			for _, record := range records {
				possible.add(record)
			}
			if !candidate.conditional && commonOK {
				definite.addAll(common.id)
				if commonKind {
					definite.addKind(common)
				}
			}
			continue
		}
		source, ok := characterTemplateSourceWithReader(candidate.path, candidateReader, candidateAdd, engines...)
		if !ok {
			complete = false
			proofComplete = false
			continue
		}
		digest := sha256.Sum256([]byte(source))
		evidence = append(evidence, model.CharacterTemplateEvidence{
			Identity: candidate.path, Source: source, SHA256: hex.EncodeToString(digest[:]), Conditional: candidate.conditional,
		})
		records, runtime, runtimeOK := parseCharacterTemplatesWithAliasesAndPolicies(source, characterTemplateCaseMode(ignoreCase), characterTemplateFullSpaceMode(fullSpace), reader.replacement, reader.fullSpace, reader.markerMode(), reader.debug, aliases["CFLAG"], aliases != nil && characterCFLAGAliasesKnown(root, reader))
		for _, record := range records {
			possible.add(record)
		}
		if candidate.conditional {
			continue
		}
		if runtimeOK {
			definite.addAll(runtime.id)
			if characterTemplateKindMatches(records, runtime) {
				definite.addKind(runtime)
			}
		}
	}
	facts := model.CharacterTemplateFacts{
		DefiniteAll: definite.all.ids(), PossibleAll: possible.all.ids(),
		DefiniteNormal: definite.normal.ids(), PossibleNormal: possible.normal.ids(),
		DefiniteSP: definite.sp.ids(), PossibleSP: possible.sp.ids(), Complete: complete,
	}
	aliasEvidence, aliasKnown, aliasComplete := characterAliasEvidenceWithReader(root, reader)
	return facts, model.CharacterCatalogEvidence{Sources: evidence, Complete: proofComplete && complete, CFLAGAliases: aliasEvidence, CFLAGAliasesKnown: aliasKnown, CFLAGAliasesComplete: aliasComplete, IgnoreCase: ignoreCase, IgnoreCaseKnown: true, SystemAllowFullSpace: fullSpace}
}

func characterAliasEvidenceWithReader(root string, reader *csvSourceReader) ([]model.CharacterAliasEvidence, bool, bool) {
	dir, entries, collisions, known, complete := characterCFLAGSourceStatus(root, reader)
	if !known {
		return nil, false, false
	}
	if !complete {
		return nil, true, false
	}
	basePath := ""
	baseValid := false
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if name != "cflag.csv" || collisions[name] {
			continue
		}
		basePath = filepath.Join(dir, entry.Name())
		decoded := reader.source(basePath)
		baseValid = decoded.readErr == nil && decoded.decodeErr == nil && !decoded.ambiguous && !decoded.logicalAmbiguous && decoded.logicalComplete
		break
	}
	var out []model.CharacterAliasEvidence
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if collisions[name] {
			continue
		}
		if name == "cflag.als" && (reader.engine != "emuera-em" || !baseValid || basePath == "") {
			continue
		}
		if name != "cflag.csv" && name != "cflag.als" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		decoded := reader.source(path)
		if decoded.readErr != nil || decoded.decodeErr != nil || decoded.ambiguous || decoded.logicalAmbiguous || !decoded.logicalComplete {
			return nil, true, false
		}
		digest := sha256.Sum256([]byte(decoded.source))
		out = append(out, model.CharacterAliasEvidence{Identity: path, Source: decoded.source, SHA256: hex.EncodeToString(digest[:])})
	}
	return out, true, true
}

func characterCFLAGSourceStatus(root string, reader *csvSourceReader) (string, []os.DirEntry, map[string]bool, bool, bool) {
	dir, ok := csvDirectoryWithReader(root, reader, nil)
	if !ok {
		return "", nil, nil, false, false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir, nil, nil, false, false
	}
	collisions := csvEntryCollisions(entries)
	if collisions["cflag.csv"] || reader.engine == "emuera-em" && collisions["cflag.als"] {
		return dir, entries, collisions, true, false
	}
	baseFound := false
	baseValid := true
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if name != "cflag.csv" {
			continue
		}
		baseFound = true
		decoded := reader.source(filepath.Join(dir, entry.Name()))
		baseValid = decoded.readErr == nil && decoded.decodeErr == nil && !decoded.ambiguous && !decoded.logicalAmbiguous && decoded.logicalComplete
		break
	}
	if baseFound && !baseValid {
		return dir, entries, collisions, true, false
	}
	if reader.engine == "emuera-em" {
		for _, entry := range entries {
			if strings.ToLower(entry.Name()) != "cflag.als" {
				continue
			}
			decoded := reader.source(filepath.Join(dir, entry.Name()))
			if decoded.readErr != nil || decoded.decodeErr != nil || decoded.ambiguous || decoded.logicalAmbiguous || !decoded.logicalComplete {
				return dir, entries, collisions, true, false
			}
		}
	}
	return dir, entries, collisions, true, true
}

func characterCFLAGAliasesKnown(root string, reader *csvSourceReader) bool {
	_, _, _, known, complete := characterCFLAGSourceStatus(root, reader)
	return known && complete
}

func parseCharacterTemplatesWithAliasesAndPolicies(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string, lexicalFullSpace model.TriState, markers runtimelex.MarkerMode, debug bool, aliases map[string]int, aliasesKnown bool) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	caseModes := []characterTemplateCasePolicy{policy}
	if policy == characterTemplateCaseUnknown {
		caseModes = []characterTemplateCasePolicy{characterTemplateCaseInsensitive, characterTemplateCaseSensitive}
	}
	spaceModes := []characterTemplateFullSpacePolicy{fullSpace}
	if fullSpace == characterTemplateFullSpaceUnknown {
		spaceModes = []characterTemplateFullSpacePolicy{characterTemplateFullSpaceEnabled, characterTemplateFullSpaceDisabled}
	}
	var records []characterTemplateRecord
	var runtime characterTemplateRecord
	runtimeOK, haveRuntime := true, false
	for _, caseMode := range caseModes {
		for _, spaceMode := range spaceModes {
			parsed, current, ok := parseCharacterTemplatesSingleWithAliases(source, caseMode, spaceMode, replacement, lexicalFullSpace, markers, debug, aliases, aliasesKnown)
			records = append(records, parsed...)
			if !ok {
				runtimeOK = false
			} else if !haveRuntime {
				runtime, haveRuntime = current, true
			} else if runtime != current {
				runtimeOK = false
			}
		}
	}
	return records, runtime, runtimeOK && haveRuntime
}

func parseCharacterTemplatesSingleWithAliases(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string, lexicalFullSpace model.TriState, markers runtimelex.MarkerMode, debug bool, aliases map[string]int, aliasesKnown bool) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	parser := characterTemplateParser{aliases: aliases, aliasesKnown: aliasesKnown}
	for _, row := range runtimeSourceRowsWithReplacementPolicyAndMarkers(source, replacement, lexicalFullSpace, markers, debug) {
		line := trimCharacterTemplatePrefix(row.Text, fullSpace)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		parser.consume(strings.Split(line, ","), policy)
	}
	if parser.current != nil {
		parser.records = append(parser.records, *parser.current)
	}
	return parser.records, parser.runtime, parser.runtimeOK
}

func characterTemplateSourceWithReader(path string, reader *csvSourceReader, add func(string, int, string, string), engines ...string) (string, bool) {
	if reader == nil {
		reader = newCSVSourceReader(runtimeEngine(engines))
	}
	decoded := reader.source(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return "", false
	}
	if decoded.decodeErr != nil {
		if add != nil {
			add(path, 1, "ERA001", "cannot decode runtime CSV: "+decoded.decodeErr.Error())
		}
		return "", false
	}
	if !decoded.logicalComplete {
		return "", false
	}
	if decoded.ambiguous || decoded.logicalAmbiguous {
		return "", false
	}
	return decoded.source, true
}

func characterTemplateKindMatches(records []characterTemplateRecord, target characterTemplateRecord) bool {
	if target.kind == characterTemplateUnknown || len(records) == 0 {
		return false
	}
	return records[0].id == target.id && records[0].kind == target.kind
}

type characterTemplatePath struct {
	path        string
	conditional bool
}

func characterTemplatePathsWithReader(root string, search model.TriState, reader *csvSourceReader, add func(string, int, string, string)) ([]characterTemplatePath, bool) {
	dirs, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, "CSV")
	if err != nil {
		if reader != nil {
			reader.reportReadError(root, err, add)
		}
		return nil, false
	}
	if len(dirs) == 0 {
		return nil, false
	}
	var paths []characterTemplatePath
	complete := !ambiguous && len(dirs) == 1
	for _, dir := range dirs {
		candidates, ok := characterTemplatePathsInDirWithReader(dir, search, len(dirs) > 1, reader, add)
		paths = append(paths, candidates...)
		complete = complete && ok
	}
	sort.Slice(paths, func(i, j int) bool { return paths[i].path < paths[j].path })
	return paths, complete
}

func characterTemplatePathsInDirWithReader(dir string, search model.TriState, ambiguous bool, reader *csvSourceReader, add func(string, int, string, string)) ([]characterTemplatePath, bool) {
	directReader := reader
	if ambiguous {
		directReader = nil
	}
	direct, complete := characterTemplateFilesWithReader(dir, false, directReader, add)
	for i := range direct {
		direct[i].conditional = direct[i].conditional || ambiguous
	}
	if search == model.TriDisabled {
		return direct, complete
	}
	recursiveReader := reader
	if ambiguous || search == model.TriUnknown {
		recursiveReader = nil
	}
	recursive, ok := characterTemplateFilesWithReader(dir, true, recursiveReader, add)
	for _, candidate := range recursive {
		if filepath.Dir(candidate.path) != dir {
			candidate.conditional = candidate.conditional || search == model.TriUnknown
			direct = append(direct, candidate)
		}
	}
	return direct, complete && ok
}

func characterTemplateFilesWithReader(root string, recursive bool, reader *csvSourceReader, add func(string, int, string, string)) ([]characterTemplatePath, bool) {
	var paths []characterTemplatePath
	complete := true
	engine := "common"
	if reader != nil {
		engine = reader.engine
	}
	if !recursive {
		entries, err := os.ReadDir(root)
		if err != nil {
			if reader != nil {
				reader.reportReadError(root, err, add)
			}
			return nil, false
		}
		for _, entry := range entries {
			matches, conditional := characterTemplateFileMatch(entry.Name(), engine)
			if !matches || entry.IsDir() {
				continue
			}
			path := filepath.Join(root, entry.Name())
			isDir, err := runtimeEntryIsDir(path, entry)
			if err != nil {
				if reader != nil {
					decoded := reader.source(path)
					reader.reportReadError(path, decoded.readErr, add)
				}
				complete = false
				continue
			}
			if !isDir {
				paths = append(paths, characterTemplatePath{path: path, conditional: conditional})
				complete = complete && !conditional
			}
		}
		return paths, markCharacterTemplateCollisions(paths, root, true, engine) && complete
	}
	var issues []sourceDiscoveryIssue
	err := walkRuntimeDirectoriesWithPolicy(root, nil, func(path string, entry os.DirEntry, isDir bool) error {
		matches, conditional := characterTemplateFileMatch(entry.Name(), engine)
		if !isDir && matches {
			paths = append(paths, characterTemplatePath{path: path, conditional: conditional})
			complete = complete && !conditional
		}
		return nil
	}, &issues, func(_ string, entry os.DirEntry) bool {
		matches, _ := characterTemplateFileMatch(entry.Name(), engine)
		return entry.IsDir() || matches
	})
	if reader != nil {
		for _, issue := range issues {
			// An observed entry that disappears is an input error, not an absent optional file.
			if _, exists := reader.readErrors[issue.path]; !exists {
				reader.readErrors[issue.path] = issue.err
			}
			reader.reportReadError(issue.path, issue.err, add)
		}
	}
	if err == errIncompleteWalk {
		complete = false
		err = nil
	}
	unambiguous := markCharacterTemplateCollisions(paths, root, false, engine)
	return paths, complete && err == nil && unambiguous
}

func runtimeEntryIsDir(path string, entry os.DirEntry) (bool, error) {
	if entry.IsDir() {
		return true, nil
	}
	if entry.Type()&os.ModeSymlink == 0 {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.IsDir(), nil
}

func markCharacterTemplateCollisions(paths []characterTemplatePath, root string, direct bool, engine string) bool {
	var ordinalCounts, legacyCounts map[string]int
	if engine != "emuera-1824" {
		ordinalCounts = make(map[string]int, len(paths))
	}
	if engine != "emuera-em" {
		legacyCounts = make(map[string]int, len(paths))
	}
	keys := make([][2]string, len(paths))
	for i, candidate := range paths {
		key := filepath.Base(candidate.path)
		if !direct {
			relative, err := filepath.Rel(root, candidate.path)
			if err == nil {
				key = filepath.ToSlash(relative)
			}
		}
		if ordinalCounts != nil {
			keys[i][0] = preloadPathFold(key)
			ordinalCounts[keys[i][0]]++
		}
		if legacyCounts != nil {
			keys[i][1] = strings.ToLower(key)
			legacyCounts[keys[i][1]]++
		}
	}
	complete := true
	for i := range paths {
		if ordinalCounts[keys[i][0]] > 1 || legacyCounts[keys[i][1]] > 1 {
			paths[i].conditional = true
			complete = false
		}
	}
	return complete
}

func characterTemplateFileMatch(name, engine string) (bool, bool) {
	base, ext := strings.TrimSuffix(name, filepath.Ext(name)), filepath.Ext(name)
	if !strings.HasPrefix(strings.ToUpper(base), "CHARA") {
		return false, false
	}
	modern := preloadPathFold(ext) == ".CSV"
	legacy := strings.EqualFold(ext, ".csv")
	switch engine {
	case "emuera-em":
		return modern, false
	case "emuera-1824":
		return legacy, false
	default:
		return modern || legacy, modern != legacy
	}
}

func parseCharacterTemplates(source string) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPolicy(source, characterTemplateCaseInsensitive)
}

type characterTemplateCasePolicy uint8

const (
	characterTemplateCaseInsensitive characterTemplateCasePolicy = iota
	characterTemplateCaseSensitive
	characterTemplateCaseUnknown
)

func characterTemplateCaseMode(ignoreCase model.TriState) characterTemplateCasePolicy {
	switch ignoreCase {
	case model.TriDisabled:
		return characterTemplateCaseSensitive
	case model.TriUnknown:
		return characterTemplateCaseUnknown
	default:
		return characterTemplateCaseInsensitive
	}
}

type characterTemplateFullSpacePolicy uint8

const (
	characterTemplateFullSpaceEnabled characterTemplateFullSpacePolicy = iota
	characterTemplateFullSpaceDisabled
	characterTemplateFullSpaceUnknown
)

func characterTemplateFullSpaceMode(value model.TriState) characterTemplateFullSpacePolicy {
	switch value {
	case model.TriDisabled:
		return characterTemplateFullSpaceDisabled
	case model.TriUnknown:
		return characterTemplateFullSpaceUnknown
	default:
		return characterTemplateFullSpaceEnabled
	}
}

func parseCharacterTemplatesWithPolicy(source string, policy characterTemplateCasePolicy) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPolicies(source, policy, characterTemplateFullSpaceEnabled)
}

func parseCharacterTemplatesWithPolicies(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPoliciesAndReplacement(source, policy, fullSpace, " ")
}

func parseCharacterTemplatesWithPoliciesAndReplacement(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPoliciesAndReplacementAndLexicalSpace(source, policy, fullSpace, replacement, model.TriEnabled)
}

func parseCharacterTemplatesWithPoliciesAndReplacementAndLexicalSpace(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string, lexicalFullSpace model.TriState) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	return parseCharacterTemplatesWithPoliciesAndReplacementAndLexicalSpaceWithMarkers(source, policy, fullSpace, replacement, lexicalFullSpace, runtimelex.MarkersNone, false)
}

func parseCharacterTemplatesWithPoliciesAndReplacementAndLexicalSpaceWithMarkers(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string, lexicalFullSpace model.TriState, markers runtimelex.MarkerMode, debug bool) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	caseModes := []characterTemplateCasePolicy{policy}
	if policy == characterTemplateCaseUnknown {
		caseModes = []characterTemplateCasePolicy{characterTemplateCaseInsensitive, characterTemplateCaseSensitive}
	}
	fullSpaceModes := []characterTemplateFullSpacePolicy{fullSpace}
	if fullSpace == characterTemplateFullSpaceUnknown {
		fullSpaceModes = []characterTemplateFullSpacePolicy{characterTemplateFullSpaceEnabled, characterTemplateFullSpaceDisabled}
	}
	var records []characterTemplateRecord
	var runtime characterTemplateRecord
	runtimeOK := true
	haveRuntime := false
	for _, caseMode := range caseModes {
		for _, fullSpaceMode := range fullSpaceModes {
			parsed, current, ok := parseCharacterTemplatesSingleWithPoliciesAndMarkers(source, caseMode, fullSpaceMode, replacement, lexicalFullSpace, markers, debug)
			records = append(records, parsed...)
			if !ok {
				runtimeOK = false
				continue
			}
			if !haveRuntime {
				runtime, haveRuntime = current, true
			} else if runtime != current {
				runtimeOK = false
			}
		}
	}
	if !runtimeOK || !haveRuntime {
		return records, characterTemplateRecord{}, false
	}
	return records, runtime, true
}

func parseCharacterTemplatesSingleWithPoliciesAndMarkers(source string, policy characterTemplateCasePolicy, fullSpace characterTemplateFullSpacePolicy, replacement string, lexicalFullSpace model.TriState, markers runtimelex.MarkerMode, debug bool) ([]characterTemplateRecord, characterTemplateRecord, bool) {
	parser := characterTemplateParser{}
	for _, row := range runtimeSourceRowsWithReplacementPolicyAndMarkers(source, replacement, lexicalFullSpace, markers, debug) {
		line := row.Text
		line = trimCharacterTemplatePrefix(line, fullSpace)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		parser.consume(strings.Split(line, ","), policy)
	}
	if parser.current != nil {
		parser.records = append(parser.records, *parser.current)
	}
	return parser.records, parser.runtime, parser.runtimeOK
}

func trimCharacterTemplatePrefix(line string, fullSpace characterTemplateFullSpacePolicy) string {
	for {
		trimmed := strings.TrimLeft(line, " \t")
		if fullSpace == characterTemplateFullSpaceEnabled {
			trimmed = strings.TrimLeft(trimmed, "　")
		}
		if trimmed == line {
			return line
		}
		line = trimmed
	}
}

type characterTemplateParser struct {
	records      []characterTemplateRecord
	current      *characterTemplateRecord
	runtime      characterTemplateRecord
	runtimeOK    bool
	aliases      map[string]int
	aliasesKnown bool
}

func (p *characterTemplateParser) consume(fields []string, policy characterTemplateCasePolicy) {
	if len(fields) < 2 {
		return
	}
	key := fields[0]
	if isCharacterNumberKeyWithPolicy(key, policy) {
		p.number(fields[1])
		return
	}
	if p.current != nil {
		applyCharacterFlag(p.current, key, fields, p.aliases, p.aliasesKnown)
	}
	if p.runtimeOK {
		applyCharacterFlag(&p.runtime, key, fields, p.aliases, p.aliasesKnown)
	}
}

func (p *characterTemplateParser) number(source string) {
	if p.current != nil {
		return
	}
	id, err := parseRuntimeInt64(source, true, 64)
	if err != nil {
		p.current = nil
		return
	}
	p.current = &characterTemplateRecord{id: id, kind: characterTemplateNormal}
	if !p.runtimeOK {
		p.runtime = *p.current
		p.runtimeOK = true
	}
}

func applyCharacterFlag(current *characterTemplateRecord, key string, fields []string, aliases map[string]int, aliasesKnown bool) {
	if !isCharacterFlagKey(key) || len(fields) < 2 {
		return
	}
	selector := fields[1]
	numeric := strings.TrimRightFunc(selector, unicode.IsSpace)
	if numeric != "0" {
		index, err := parseCharacterSelectorInt(numeric)
		if err != nil {
			if characterSelectorMayBeNumeric(numeric) || !aliasesKnown {
				current.kind = characterTemplateUnknown
				return
			}
			index, found := characterAliasIndex(aliases, selector)
			if !found || index != 0 {
				if !found && !aliasesKnown {
					current.kind = characterTemplateUnknown
				}
				return
			}
		} else if index != 0 {
			return
		}
	}
	value := int64(1)
	if len(fields) >= 3 {
		parsed, err := parseCharacterSelectorInt(fields[2])
		if err != nil {
			if hasLeadingASCIIWhitespace(fields[2]) {
				parsed = 1
			} else {
				current.kind = characterTemplateUnknown
				return
			}
		}
		value = parsed
	}
	if value != 0 {
		current.kind = characterTemplateSP
	} else {
		current.kind = characterTemplateNormal
	}
}

func hasLeadingASCIIWhitespace(source string) bool {
	return source != "" && (source[0] == ' ' || source[0] == '\t' || source[0] == '\r' || source[0] == '\n')
}

func characterSelectorMayBeNumeric(source string) bool {
	if len(source) > 0 && (source[0] == '+' || source[0] == '-') {
		source = source[1:]
	}
	return len(source) > 0 && source[0] >= '0' && source[0] <= '9'
}

func parseCharacterSelectorInt(source string) (int64, error) {
	if !utf8.ValidString(source) || !characterSelectorMayBeNumeric(source) {
		return 0, strconv.ErrSyntax
	}
	negative := source[0] == '-'
	if source[0] == '+' || negative {
		source = source[1:]
	}
	base, start := 10, 0
	if len(source) >= 2 && source[0] == '0' {
		switch source[1] {
		case 'x', 'X':
			base, start = 16, 2
		case 'b', 'B':
			base, start = 2, 2
		}
	}
	end := start
	for end < len(source) {
		c := source[end]
		if c >= '0' && c <= '9' {
			if base == 2 && c > '1' {
				return 0, strconv.ErrSyntax
			}
			end++
			continue
		}
		if base == 16 && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			end++
			continue
		}
		break
	}
	if end == start {
		return 0, strconv.ErrSyntax
	}
	if end < len(source) {
		next, _ := utf8.DecodeRuneInString(source[end:])
		if unicode.IsDigit(next) || next == 'p' || next == 'P' || next == 'e' || next == 'E' {
			return 0, strconv.ErrSyntax
		}
	}
	var value int64
	if base == 10 {
		parsed, err := strconv.ParseInt(source[start:end], base, 64)
		if err != nil {
			return 0, err
		}
		value = parsed
	} else {
		parsed, err := strconv.ParseUint(source[start:end], base, 64)
		if err != nil {
			return 0, err
		}
		value = int64(parsed)
	}
	if negative {
		if value == -1<<63 {
			return 0, strconv.ErrRange
		}
		value = -value
	}
	return value, nil
}

func characterAliasIndex(aliases map[string]int, selector string) (int64, bool) {
	index, ok := aliases[selector]
	return int64(index), ok
}

func isCharacterNumberKeyWithPolicy(key string, policy characterTemplateCasePolicy) bool {
	if key == "番号" || key == "NO" {
		return true
	}
	return (policy == characterTemplateCaseInsensitive || policy == characterTemplateCaseUnknown) && strings.EqualFold(key, "NO")
}

func isCharacterFlagKey(key string) bool {
	return strings.EqualFold(key, "CFLAG") || key == "フラグ"
}

type templateIDBuilder map[int64]struct{}

func (b templateIDBuilder) add(id int64) { b[id] = struct{}{} }

func (b templateIDBuilder) ids() model.TemplateIDs {
	ids := make(model.TemplateIDs, 0, len(b))
	for id := range b {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

type templateFactBuilder struct {
	all    templateIDBuilder
	normal templateIDBuilder
	sp     templateIDBuilder
}

func (b *templateFactBuilder) add(record characterTemplateRecord) {
	b.addAll(record.id)
	b.addKind(record)
}

func (b *templateFactBuilder) addAll(id int64) {
	if b.all == nil {
		b.all = templateIDBuilder{}
		b.normal = templateIDBuilder{}
		b.sp = templateIDBuilder{}
	}
	b.all.add(id)
}

func (b *templateFactBuilder) addKind(record characterTemplateRecord) {
	b.addAll(record.id)
	switch record.kind {
	case characterTemplateNormal:
		b.normal.add(record.id)
	case characterTemplateSP:
		b.sp.add(record.id)
	case characterTemplateUnknown:
		b.normal.add(record.id)
		b.sp.add(record.id)
	}
}
