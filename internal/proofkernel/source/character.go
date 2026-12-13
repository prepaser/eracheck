package source

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type CharacterEffectStatus uint8

const (
	CharacterEffectUnknown CharacterEffectStatus = iota
	CharacterEffectCertified
	CharacterEffectRejected
)

type CharacterSPMode uint8

const (
	CharacterSPUnknown CharacterSPMode = iota
	CharacterSPEnabled
	CharacterSPDisabled
)

// CharacterCaseMode binds CSV header matching to IgnoreCase. The zero value uses case-insensitive matching.
type CharacterCaseMode uint8

const (
	CharacterCaseInsensitive CharacterCaseMode = iota
	CharacterCaseSensitive
	CharacterCaseUnknown
)

// CharacterFullSpaceMode binds CSV line-prefix matching to SystemAllowFullSpace. The zero value allows full-width spaces.
type CharacterFullSpaceMode uint8

const (
	CharacterFullSpaceEnabled CharacterFullSpaceMode = iota
	CharacterFullSpaceDisabled
	CharacterFullSpaceUnknown
)

// CharacterCatalog is loader evidence, not a frontend parse result. Every
// source is authenticated and independently parsed before it affects a claim.
type CharacterCatalog struct {
	Sources              []CharacterCatalogSource
	CFLAGAliases         []CharacterAliasSource
	CFLAGAliasesKnown    bool
	CFLAGAliasesComplete bool
	Complete             bool
	SPCharacters         CharacterSPMode
	CaseMode             CharacterCaseMode
	CaseModeKnown        bool
	FullSpace            CharacterFullSpaceMode
	Markers              pkpolicy.SourceMarkerMode
	Debug                bool
}

type CharacterAliasSource struct {
	Identity string
	Source   string
	SHA256   string
}

type CharacterCatalogSource struct {
	Identity    string
	Source      string
	SHA256      string
	Conditional bool
}

type CharacterEffectWitness struct {
	Source  string
	Command string
	IDs     []int64
	Catalog CharacterCatalog
}

func VerifyCharacterEffect(witness CharacterEffectWitness) CharacterEffectStatus {
	command, ids, exact := sourceCharacterCommand(witness.Source)
	if command == "" || command != normalizeCommand(witness.Command) ||
		!sameCharacterIDs(ids, witness.IDs) || !validCharacterCommand(command, len(ids)) {
		return CharacterEffectUnknown
	}
	if command == "ADDSPCHARA" {
		switch witness.Catalog.SPCharacters {
		case CharacterSPDisabled:
			return CharacterEffectRejected
		case CharacterSPUnknown:
			return CharacterEffectUnknown
		}
	}
	if !exact || len(ids) == 0 {
		return CharacterEffectUnknown
	}
	catalog, ok := authenticateCharacterCatalog(witness.Catalog)
	if !ok {
		return CharacterEffectUnknown
	}
	status := CharacterEffectCertified
	for _, id := range ids {
		if catalog.definite(command, id) {
			continue
		}
		if catalog.complete && !catalog.possible(command, id) {
			return CharacterEffectRejected
		}
		status = CharacterEffectUnknown
	}
	return status
}

func validCharacterCommand(command string, arity int) bool {
	contract, ok := contracts.VerifierCommandContractAnyRuntime(command, arity)
	return ok && contract.Disposition == "modeled" && contract.Effect == "character"
}

func sourceCharacterCommand(source string) (string, []int64, bool) {
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "ADDCHARA" && command != "ADDSPCHARA" {
		return "", nil, false
	}
	parts := strings.Split(rest, ",")
	if len(parts) == 0 || strings.TrimSpace(rest) == "" {
		return command, nil, false
	}
	ids := make([]int64, len(parts))
	for i, part := range parts {
		value, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil {
			return command, nil, false
		}
		ids[i] = value
	}
	return command, ids, true
}

func sameCharacterIDs(left, right []int64) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

type authenticatedCharacterCatalog struct {
	complete       bool
	normal         map[int64]bool
	sp             map[int64]bool
	possibleNormal map[int64]bool
	possibleSP     map[int64]bool
}

func (c authenticatedCharacterCatalog) definite(command string, id int64) bool {
	if command == "ADDSPCHARA" {
		return c.sp[id]
	}
	return c.normal[id]
}

func (c authenticatedCharacterCatalog) possible(command string, id int64) bool {
	if command == "ADDSPCHARA" {
		return c.possibleSP[id]
	}
	return c.possibleNormal[id]
}

func authenticateCharacterCatalog(catalog CharacterCatalog) (authenticatedCharacterCatalog, bool) {
	if len(catalog.Sources) == 0 {
		return newAuthenticatedCharacterCatalog(catalog.Complete), catalog.Complete
	}
	out := newAuthenticatedCharacterCatalog(catalog.Complete)
	seen := make(map[string]bool, len(catalog.Sources))
	aliases, aliasesOK := authenticateCharacterAliases(catalog.CFLAGAliases, catalog.CFLAGAliasesKnown, catalog.CFLAGAliasesComplete, catalog.CaseMode, catalog.FullSpace, catalog.Markers, catalog.Debug)
	if !aliasesOK {
		return authenticatedCharacterCatalog{}, false
	}
	aliasesKnown := catalog.CFLAGAliasesKnown || len(catalog.CFLAGAliases) > 0
	for _, source := range catalog.Sources {
		if !acceptCharacterCatalogSource(source, seen) {
			return authenticatedCharacterCatalog{}, false
		}
		mode := catalog.CaseMode
		if !catalog.CaseModeKnown {
			mode = CharacterCaseInsensitive
		}
		records, runtime, runtimeOK := parseCharacterCatalogSourceWithPoliciesAndMarkersAndAliases(source.Source, mode, catalog.FullSpace, catalog.Markers, catalog.Debug, aliases, aliasesKnown)
		out.addPossible(records)
		out.addDefinite(source, records, runtime, runtimeOK)
	}
	return out, true
}

func authenticateCharacterAliases(sources []CharacterAliasSource, known, complete bool, policy CharacterCaseMode, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, limits ...int) (map[string]int, bool) {
	if known && !complete {
		return nil, false
	}
	aliases := make(map[string]int)
	seen := make(map[string]bool, len(sources))
	ordered := append([]CharacterAliasSource(nil), sources...)
	sort.SliceStable(ordered, func(i, j int) bool {
		leftCSV := strings.EqualFold(filepath.Ext(ordered[i].Identity), ".csv")
		rightCSV := strings.EqualFold(filepath.Ext(ordered[j].Identity), ".csv")
		if leftCSV != rightCSV {
			return leftCSV
		}
		return ordered[i].Identity < ordered[j].Identity
	})
	for _, source := range ordered {
		if source.Identity == "" || seen[source.Identity] {
			return nil, false
		}
		digest := sha256.Sum256([]byte(source.Source))
		if source.SHA256 != hex.EncodeToString(digest[:]) {
			return nil, false
		}
		seen[source.Identity] = true
		if strings.EqualFold(filepath.Ext(source.Identity), ".csv") {
			if !parseCharacterCSVNameSource(source.Source, fullSpace, markers, debug, aliases, limits...) {
				return nil, false
			}
		} else if !parseCharacterAliasSource(source.Source, fullSpace, markers, debug, aliases, true) {
			return nil, false
		}
	}
	return aliases, true
}

// CharacterCFLAGKey verifies the CFLAG keyword table from its source files.
func CharacterCFLAGKey(catalog CharacterCatalog, key string) (int, bool, bool) {
	table, ok := CharacterCFLAGKeys(catalog)
	if !ok {
		return 0, false, false
	}
	index, exists := table.Lookup(key)
	return index, exists, true
}

type CharacterKeys struct {
	aliases map[string]int
}

func (keys CharacterKeys) Lookup(key string) (int, bool) {
	index, exists := keys.aliases[key]
	return index, key != "" && exists
}

func (keys CharacterKeys) Empty() bool { return len(keys.aliases) == 0 }

func CharacterRelationKeys(catalog CharacterCatalog) (CharacterKeys, bool) {
	if !catalog.Complete || catalog.FullSpace == CharacterFullSpaceUnknown {
		return CharacterKeys{}, false
	}
	lexicalFullSpace := runtimelex.FullSpaceEnabled
	if catalog.FullSpace == CharacterFullSpaceDisabled {
		lexicalFullSpace = runtimelex.FullSpaceDisabled
	}
	aliases := make(map[string]int)
	seen := make(map[string]bool, len(catalog.Sources))
	for _, source := range catalog.Sources {
		if source.Conditional || !acceptCharacterCatalogSource(source, seen) {
			return CharacterKeys{}, false
		}
		logical := runtimelex.Lines(source.Source, runtimelex.Policy{Replacement: " ", ReplacementKnown: true, FullSpace: lexicalFullSpace, Markers: pkpolicy.RuntimeMarkerMode(catalog.Markers), Debug: catalog.Debug})
		if !logical.Complete || logical.Ambiguous {
			return CharacterKeys{}, false
		}
		var id int64
		hasID := false
		names := make(map[string]string)
		for _, row := range logical.Rows {
			line := trimCharacterCatalogPrefix(row.Text, catalog.FullSpace)
			if line == "" || strings.HasPrefix(line, ";") {
				continue
			}
			fields := strings.Split(line, ",")
			if len(fields) < 2 {
				return CharacterKeys{}, false
			}
			if isCharacterCatalogHeaderWithPolicy(fields[0], catalog.CaseMode) {
				if hasID || catalog.CaseMode == CharacterCaseUnknown && fields[0] != "NO" && fields[0] != "番号" {
					return CharacterKeys{}, false
				}
				var err error
				id, err = parseCharacterCatalogInteger(fields[1])
				if err != nil {
					return CharacterKeys{}, false
				}
				hasID = true
				continue
			}
			if !hasID {
				return CharacterKeys{}, false
			}
			name := strings.ToUpper(fields[0])
			switch name {
			case "NAME", "名前":
				name = "NAME"
			case "CALLNAME", "呼び名":
				name = "CALLNAME"
			case "NICKNAME", "あだ名":
				name = "NICKNAME"
			case "MASTERNAME", "主人の呼び方":
				name = "MASTERNAME"
			default:
				if name == "CSTR" && len(fields) < 3 {
					return CharacterKeys{}, false
				}
				continue
			}
			names[name] = fields[1]
		}
		if !hasID {
			return CharacterKeys{}, false
		}
		for _, name := range names {
			if name != "" {
				aliases[name] = int(id)
			}
		}
	}
	return CharacterKeys{aliases: aliases}, true
}

func CharacterCFLAGKeys(catalog CharacterCatalog, limits ...int) (CharacterKeys, bool) {
	if !catalog.CFLAGAliasesKnown || !catalog.CFLAGAliasesComplete || catalog.FullSpace == CharacterFullSpaceUnknown {
		return CharacterKeys{}, false
	}
	csvCount, aliasCount := 0, 0
	for _, source := range catalog.CFLAGAliases {
		ext := filepath.Ext(source.Identity)
		if !strings.EqualFold(strings.TrimSuffix(filepath.Base(source.Identity), ext), "CFLAG") ||
			!strings.EqualFold(ext, ".csv") && !strings.EqualFold(ext, ".als") {
			return CharacterKeys{}, false
		}
		if strings.EqualFold(ext, ".csv") {
			csvCount++
		} else {
			aliasCount++
		}
	}
	if csvCount > 1 || aliasCount > 1 || aliasCount != 0 && csvCount == 0 {
		return CharacterKeys{}, false
	}
	aliases, ok := authenticateCharacterAliases(catalog.CFLAGAliases, true, true, catalog.CaseMode, catalog.FullSpace, catalog.Markers, catalog.Debug, limits...)
	if !ok {
		return CharacterKeys{}, false
	}
	return CharacterKeys{aliases: aliases}, true
}

func CharacterCSVKey(sources []CharacterAliasSource, variable, key string, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool) (int, bool, bool) {
	table, ok := CharacterCSVKeys(sources, variable, fullSpace, markers, debug)
	if !ok {
		return 0, false, false
	}
	index, exists := table.Lookup(key)
	return index, exists, true
}

func CharacterCSVKeys(sources []CharacterAliasSource, variable string, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, limits ...int) (CharacterKeys, bool) {
	if len(sources) == 0 || fullSpace == CharacterFullSpaceUnknown {
		return CharacterKeys{}, false
	}
	csvCount, aliasCount := 0, 0
	for _, source := range sources {
		ext := filepath.Ext(source.Identity)
		if !strings.EqualFold(strings.TrimSuffix(filepath.Base(source.Identity), ext), variable) ||
			!strings.EqualFold(ext, ".csv") && !strings.EqualFold(ext, ".als") {
			return CharacterKeys{}, false
		}
		if strings.EqualFold(ext, ".csv") {
			csvCount++
		} else {
			aliasCount++
		}
	}
	if csvCount != 1 || aliasCount > 1 {
		return CharacterKeys{}, false
	}
	aliases, ok := authenticateCharacterAliases(sources, true, true, CharacterCaseSensitive, fullSpace, markers, debug, limits...)
	if !ok {
		return CharacterKeys{}, false
	}
	return CharacterKeys{aliases: aliases}, true
}

func parseCharacterCSVNameSource(source string, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, aliases map[string]int, limits ...int) bool {
	indices := map[int]string{}
	lexicalFullSpace := runtimelex.FullSpaceEnabled
	if fullSpace == CharacterFullSpaceDisabled {
		lexicalFullSpace = runtimelex.FullSpaceDisabled
	}
	logical := runtimelex.Lines(source, runtimelex.Policy{Replacement: " ", ReplacementKnown: true, FullSpace: lexicalFullSpace, Markers: pkpolicy.RuntimeMarkerMode(markers), Debug: debug})
	if !logical.Complete || logical.Ambiguous {
		return false
	}
	for _, row := range logical.Rows {
		line := trimCharacterCatalogPrefix(row.Text, fullSpace)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			return false
		}
		index, err := strconv.ParseInt(strings.Trim(fields[0], " \t\r\n\v\f"), 10, 32)
		if err != nil || index < 0 {
			return false
		}
		if len(limits) != 0 && index >= int64(limits[0]) {
			continue
		}
		indices[int(index)] = fields[1]
	}
	keys := make([]int, 0, len(indices))
	for index := range indices {
		keys = append(keys, index)
	}
	sort.Ints(keys)
	for _, index := range keys {
		name := indices[index]
		if name != "" {
			if _, exists := aliases[name]; !exists {
				aliases[name] = index
			}
		}
	}
	return true
}

func parseCharacterAliasSource(source string, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, aliases map[string]int, ignoreExisting bool) bool {
	lexicalFullSpace := runtimelex.FullSpaceEnabled
	if fullSpace == CharacterFullSpaceDisabled {
		lexicalFullSpace = runtimelex.FullSpaceDisabled
	}
	logical := runtimelex.Lines(source, runtimelex.Policy{Replacement: " ", ReplacementKnown: true, FullSpace: lexicalFullSpace, Markers: pkpolicy.RuntimeMarkerMode(markers), Debug: debug})
	if !logical.Complete || logical.Ambiguous {
		return false
	}
	preexisting := make(map[string]bool, len(aliases))
	for name := range aliases {
		preexisting[name] = true
	}
	seenInSource := make(map[string]bool)
	for _, row := range logical.Rows {
		line := trimCharacterCatalogPrefix(row.Text, fullSpace)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			return false
		}
		index, err := strconv.ParseInt(strings.Trim(fields[0], " \t\r\n\v\f"), 10, 32)
		if err != nil {
			return false
		}
		name := fields[1]
		if name == "" {
			return false
		}
		if seenInSource[name] {
			return false
		}
		seenInSource[name] = true
		if _, exists := aliases[name]; exists {
			if ignoreExisting && preexisting[name] {
				continue
			}
			return false
		}
		aliases[name] = int(index)
	}
	return true
}

func newAuthenticatedCharacterCatalog(complete bool) authenticatedCharacterCatalog {
	return authenticatedCharacterCatalog{
		complete: complete, normal: map[int64]bool{}, sp: map[int64]bool{},
		possibleNormal: map[int64]bool{}, possibleSP: map[int64]bool{},
	}
}

func acceptCharacterCatalogSource(source CharacterCatalogSource, seen map[string]bool) bool {
	if source.Identity == "" || seen[source.Identity] || !authenticatedCharacterSource(source) {
		return false
	}
	seen[source.Identity] = true
	return true
}

func (c authenticatedCharacterCatalog) addPossible(records []characterCatalogRecord) {
	for _, record := range records {
		switch record.kind {
		case characterCatalogNormal:
			c.possibleNormal[record.id] = true
		case characterCatalogSP:
			c.possibleSP[record.id] = true
		case characterCatalogUnknown:
			c.possibleNormal[record.id], c.possibleSP[record.id] = true, true
		}
	}
}

func (c authenticatedCharacterCatalog) addDefinite(source CharacterCatalogSource, records []characterCatalogRecord, runtime characterCatalogRecord, runtimeOK bool) {
	if source.Conditional || !runtimeOK || !characterCatalogRuntimeMatches(records, runtime) {
		return
	}
	switch runtime.kind {
	case characterCatalogNormal:
		c.normal[runtime.id] = true
	case characterCatalogSP:
		c.sp[runtime.id] = true
	}
}

func authenticatedCharacterSource(source CharacterCatalogSource) bool {
	digest := sha256.Sum256([]byte(source.Source))
	return source.SHA256 == hex.EncodeToString(digest[:])
}

type characterCatalogKind uint8

const (
	characterCatalogNormal characterCatalogKind = iota
	characterCatalogSP
	characterCatalogUnknown
)

type characterCatalogRecord struct {
	id   int64
	kind characterCatalogKind
}

type CharacterCatalogRecord struct {
	ID   int64
	Kind uint8
}

func parseCharacterCatalogSource(source string) ([]characterCatalogRecord, characterCatalogRecord, bool) {
	return parseCharacterCatalogSourceWithPolicies(source, CharacterCaseInsensitive, CharacterFullSpaceEnabled)
}

func ParseCharacterCatalogSource(source string) ([]CharacterCatalogRecord, CharacterCatalogRecord, bool) {
	records, runtime, ok := parseCharacterCatalogSource(source)
	converted := make([]CharacterCatalogRecord, len(records))
	for index, record := range records {
		converted[index] = CharacterCatalogRecord{ID: record.id, Kind: uint8(record.kind)}
	}
	return converted, CharacterCatalogRecord{ID: runtime.id, Kind: uint8(runtime.kind)}, ok
}

func ParseCharacterCatalogSourceWithPoliciesAndMarkers(source string, caseMode CharacterCaseMode, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool) ([]CharacterCatalogRecord, CharacterCatalogRecord, bool) {
	records, runtime, ok := parseCharacterCatalogSourceWithPoliciesAndMarkers(source, caseMode, fullSpace, markers, debug)
	converted := make([]CharacterCatalogRecord, len(records))
	for index, record := range records {
		converted[index] = CharacterCatalogRecord{ID: record.id, Kind: uint8(record.kind)}
	}
	return converted, CharacterCatalogRecord{ID: runtime.id, Kind: uint8(runtime.kind)}, ok
}

func parseCharacterCatalogSourceWithPolicies(source string, policy CharacterCaseMode, fullSpace CharacterFullSpaceMode) ([]characterCatalogRecord, characterCatalogRecord, bool) {
	return parseCharacterCatalogSourceWithPoliciesAndMarkers(source, policy, fullSpace, pkpolicy.SourceMarkersNone, false)
}

func parseCharacterCatalogSourceWithPoliciesAndMarkers(source string, policy CharacterCaseMode, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool) ([]characterCatalogRecord, characterCatalogRecord, bool) {
	return parseCharacterCatalogSourceWithPoliciesAndMarkersAndAliases(source, policy, fullSpace, markers, debug, nil, false)
}

func parseCharacterCatalogSourceWithPoliciesAndMarkersAndAliases(source string, policy CharacterCaseMode, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, aliases map[string]int, aliasesKnown bool) ([]characterCatalogRecord, characterCatalogRecord, bool) {
	caseModes := []CharacterCaseMode{policy}
	if policy == CharacterCaseUnknown {
		caseModes = []CharacterCaseMode{CharacterCaseInsensitive, CharacterCaseSensitive}
	}
	fullSpaceModes := []CharacterFullSpaceMode{fullSpace}
	if fullSpace == CharacterFullSpaceUnknown {
		fullSpaceModes = []CharacterFullSpaceMode{CharacterFullSpaceEnabled, CharacterFullSpaceDisabled}
	}
	var records []characterCatalogRecord
	var runtime characterCatalogRecord
	runtimeOK := true
	haveRuntime := false
	for _, caseMode := range caseModes {
		for _, fullSpaceMode := range fullSpaceModes {
			parsed, current, ok := parseCharacterCatalogSourceSingleWithPoliciesAndMarkersAndAliases(source, caseMode, fullSpaceMode, markers, debug, aliases, aliasesKnown)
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
		return records, characterCatalogRecord{}, false
	}
	return records, runtime, true
}

func parseCharacterCatalogSourceSingleWithPoliciesAndMarkersAndAliases(source string, policy CharacterCaseMode, fullSpace CharacterFullSpaceMode, markers pkpolicy.SourceMarkerMode, debug bool, aliases map[string]int, aliasesKnown bool) ([]characterCatalogRecord, characterCatalogRecord, bool) {
	parser := characterCatalogParser{aliases: aliases, aliasesKnown: aliasesKnown}
	lexicalFullSpace := runtimelex.FullSpaceEnabled
	if fullSpace == CharacterFullSpaceDisabled {
		lexicalFullSpace = runtimelex.FullSpaceDisabled
	}
	logical := runtimelex.Lines(source, runtimelex.Policy{
		Replacement: " ", ReplacementKnown: true, FullSpace: lexicalFullSpace,
		Markers: pkpolicy.RuntimeMarkerMode(markers), Debug: debug,
	})
	if !logical.Complete || logical.Ambiguous {
		return nil, characterCatalogRecord{}, false
	}
	for _, row := range logical.Rows {
		line := row.Text
		key, parts, ok := characterCatalogFieldsWithPolicy(line, fullSpace)
		if !ok {
			continue
		}
		if isCharacterCatalogHeaderWithPolicy(key, policy) {
			parser.header(parts)
			continue
		}
		parser.flag(key, parts)
	}
	parser.flush()
	return parser.records, parser.runtime, parser.runtimeOK
}

type characterCatalogParser struct {
	records      []characterCatalogRecord
	current      characterCatalogRecord
	currentOK    bool
	runtime      characterCatalogRecord
	runtimeOK    bool
	aliases      map[string]int
	aliasesKnown bool
}

func (p *characterCatalogParser) header(fields []string) {
	if p.currentOK {
		return
	}
	p.flush()
	p.current, p.currentOK = characterCatalogHeader(fields)
	if !p.runtimeOK && p.currentOK {
		p.runtime, p.runtimeOK = p.current, true
	}
}

func (p *characterCatalogParser) flag(key string, fields []string) {
	if p.currentOK {
		applyCharacterCatalogFlag(&p.current, key, fields, p.aliases, p.aliasesKnown)
	}
	if p.runtimeOK {
		applyCharacterCatalogFlag(&p.runtime, key, fields, p.aliases, p.aliasesKnown)
	}
}

func (p *characterCatalogParser) flush() {
	if p.currentOK {
		p.records = append(p.records, p.current)
	}
}

func characterCatalogFieldsWithPolicy(line string, fullSpace CharacterFullSpaceMode) (string, []string, bool) {
	line = trimCharacterCatalogPrefix(line, fullSpace)
	if line == "" || strings.HasPrefix(line, ";") {
		return "", nil, false
	}
	fields := strings.Split(line, ",")
	if len(fields) < 2 {
		return "", nil, false
	}
	return fields[0], fields, true
}

func trimCharacterCatalogPrefix(line string, fullSpace CharacterFullSpaceMode) string {
	for {
		trimmed := strings.TrimLeft(line, " \t")
		if fullSpace == CharacterFullSpaceEnabled {
			trimmed = strings.TrimLeft(trimmed, "　")
		}
		if trimmed == line {
			return line
		}
		line = trimmed
	}
}

func isCharacterCatalogHeaderWithPolicy(key string, policy CharacterCaseMode) bool {
	if key == "番号" || key == "NO" {
		return true
	}
	return (policy == CharacterCaseInsensitive || policy == CharacterCaseUnknown) && strings.EqualFold(key, "NO")
}

func characterCatalogHeader(fields []string) (characterCatalogRecord, bool) {
	id, err := parseCharacterCatalogInteger(fields[1])
	if err != nil {
		return characterCatalogRecord{}, false
	}
	return characterCatalogRecord{id: id, kind: characterCatalogNormal}, true
}

func parseCharacterCatalogInteger(source string) (int64, error) {
	source = strings.TrimRightFunc(source, unicode.IsSpace)
	source = strings.Trim(source, " \t\r\n\v\f")
	return strconv.ParseInt(source, 10, 64)
}

func applyCharacterCatalogFlag(record *characterCatalogRecord, key string, fields []string, aliases map[string]int, aliasesKnown bool) {
	if (!strings.EqualFold(key, "CFLAG") && key != "フラグ") || len(fields) < 2 {
		return
	}
	selector := fields[1]
	numeric := strings.TrimRightFunc(selector, unicode.IsSpace)
	if numeric != "0" {
		index, err := parseCharacterSelectorInt(numeric)
		if err != nil {
			if characterSelectorMayBeNumeric(numeric) || !aliasesKnown {
				record.kind = characterCatalogUnknown
				return
			}
			index, found := aliases[selector]
			if !found || index != 0 {
				if !found && !aliasesKnown {
					record.kind = characterCatalogUnknown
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
				record.kind = characterCatalogUnknown
				return
			}
		}
		value = parsed
	}
	if value == 0 {
		record.kind = characterCatalogNormal
	} else {
		record.kind = characterCatalogSP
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

func characterCatalogRuntimeMatches(records []characterCatalogRecord, runtime characterCatalogRecord) bool {
	return len(records) != 0 && runtime.kind != characterCatalogUnknown && records[0].id == runtime.id && records[0].kind == runtime.kind
}

func normalizeCommand(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }
