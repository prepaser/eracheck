package source

import (
	"fmt"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c *DeclarationCatalog) Policy() policy.NamePolicy {
	if c == nil {
		return policy.NamePolicy{}
	}
	return c.namePolicy
}

func (c *DeclarationCatalog) Fingerprint() string {
	if c == nil {
		return "source-catalog:none"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil {
		return "source-catalog:released"
	}
	return "source-catalog:" + c.digest + ":" + c.sourceDigest
}

func (c *DeclarationCatalog) Usable() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reader != nil && binarySaveMode(c.reader) == c.binarySave && spCharactersMode(c.reader) == c.spCharacters && functionNamesOpaque(c.reader) == c.functionNamesOpaque && builtinOverridesKey(c.reader) == c.builtinOverrideKey && (c.snapshot == nil || c.snapshotUsableLocked())
}

func (c *DeclarationCatalog) HeadersCurrent() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reader != nil && !c.incomplete && c.headersMatchLocked()
}

func (c *DeclarationCatalog) SnapshotCurrent() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reader != nil && sourceCatalogReaderDigestLocked(c) == c.sourceDigest
}

func (c *DeclarationCatalog) FunctionIndex() (map[string]bool, map[string]bool, bool) {
	if c == nil {
		return nil, nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.incomplete || !c.headersMatchLocked() {
		return nil, nil, false
	}
	functions, blocked := make(map[string]bool, len(c.counts)), make(map[string]bool)
	for name, count := range c.counts {
		if count == 1 && !c.blocked[name] {
			functions[name] = true
		} else {
			blocked[name] = true
		}
	}
	return functions, blocked, !c.functionNamesOpaque
}

func (c *DeclarationCatalog) MatchesSource(identity, headerDigest, fileDigest string) bool {
	if c == nil || identity == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	file, ok := c.files[identity]
	if !ok || c.reader == nil {
		return false
	}
	if c.snapshot != nil && c.sourceIndex != nil {
		c.sourceIndex.mu.RLock()
		defer c.sourceIndex.mu.RUnlock()
		if c.sourceIndex.released {
			return false
		}
		indexed, found := c.sourceIndex.fileLocked(identity)
		return found && indexed.HeaderDigest == file.headerDigest && indexed.SourceDigest == fileDigest
	}
	return headerDigest == file.headerDigest
}

func (c *DeclarationCatalog) MatchesFileDigest(identity, digest string) bool {
	if c == nil || identity == "" || digest == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.snapshot != nil && !c.snapshotUsableLocked() {
		return false
	}
	file, found := c.files[identity]
	if !found {
		return false
	}
	if file.sourceDigest == "" {
		current, loaded := c.digestFileLocked(identity)
		if !loaded {
			return false
		}
		file.sourceDigest = current
		c.files[identity] = file
	}
	return file.sourceDigest == digest
}

func FileDigest(identity string, lines []Line) string { return declarationFileDigest(identity, lines) }

func FileHeaderDigest(lines []Line, names policy.NamePolicy) string {
	_, digest, _, _ := readForSourceHeaders(len(lines), func(index int) Line { return lines[index] }, names)
	return digest
}

func HeaderDefinition(line Line, index int, names policy.NamePolicy) (Header, bool) {
	definition, ok := sourceHeaderDefinition(line, index, names)
	if !ok {
		return Header{}, false
	}
	return Header{Index: index, ID: definition.id, Line: line.Line, EndLine: line.EndLine, Text: definition.text, Name: definition.name, Possible: append([]string(nil), definition.possible...), Ambiguous: definition.ambiguous}, true
}

// FileView reads one catalog file without exposing its retained line storage.
type FileView struct {
	catalog  *DeclarationCatalog
	identity string
	index    int
	count    int
}

func (c *DeclarationCatalog) FileViews() ([]FileView, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.snapshot != nil && !c.snapshotUsableLocked() {
		return nil, false
	}
	count := c.reader.FileCount()
	if count < 0 {
		return nil, false
	}
	views := make([]FileView, 0, count)
	for index := 0; index < count; index++ {
		identity, lines := c.reader.FileIdentity(index), c.reader.FileLineCount(index)
		if lines < 0 {
			lines = 0
		}
		views = append(views, FileView{catalog: c, identity: identity, index: index, count: lines})
	}
	return views, true
}

func (v FileView) Identity() string { return v.identity }
func (v FileView) LineCount() int   { return v.count }
func (v FileView) Line(index int) (Line, bool) {
	if v.catalog == nil || index < 0 || index >= v.count {
		return Line{}, false
	}
	c := v.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || v.index >= c.reader.FileCount() || c.reader.FileIdentity(v.index) != v.identity || index >= c.reader.FileLineCount(v.index) {
		return Line{}, false
	}
	return c.reader.FileLine(v.index, index), true
}

func (authority ConstDeclarationAuthority) Valid(catalog *DeclarationCatalog, scope, name string, v value.Value) bool {
	return authority.valid(catalog, scope, name, v)
}

func (authority ConstDeclarationAuthority) ValidFor(catalog *DeclarationCatalog, name string, v value.Value) bool {
	return authority.valid(catalog, authority.scope, name, v)
}

// CurrentGlobalDeclarations preserves the structural declarations used to
// reconstruct a function; IssueGlobalDeclaration performs full authority issuance.
func (c *DeclarationCatalog) CurrentGlobalDeclarations(names map[string]bool) []GlobalDeclaration {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || binarySaveMode(c.reader) != c.binarySave || spCharactersMode(c.reader) != c.spCharacters {
		return nil
	}
	seen := make(map[string]bool)
	var result []GlobalDeclaration
	for _, definitions := range c.globals {
		if len(definitions) != 1 {
			continue
		}
		definition := definitions[0]
		if c.globalCounts[definition.name] != 1 || definition.ambiguous || seen[definition.name] || names != nil && !names[definition.name] {
			continue
		}
		authority := GlobalDeclarationAuthority{
			catalog: c, catalogDigest: c.digest, file: definition.file, line: definition.line, index: definition.index,
			endLine: definition.endLine, id: definition.id, ownerLine: definition.ownerLine, ownerID: definition.ownerID,
			ownerSourceLine: definition.ownerSourceLine, ownerEndLine: definition.ownerEndLine, ownerDigest: definition.ownerDigest,
			name: definition.name, sourceDigest: definition.digest,
		}
		authority.seal = sourceGlobalAuthoritySeal(authority)
		result = append(result, GlobalDeclaration{Identity: fmt.Sprintf("%s:%d", definition.file, definition.line), Source: definition.source, SHA256: definition.digest, SourceAuthority: &authority})
		seen[definition.name] = true
	}
	return result
}

type declarationFileSnapshot struct {
	identity, digest    string
	lines               []Line
	headers, rawHeaders []int
}

func makeDeclarationFileSnapshot(identity, digest string, lines []Line) *declarationFileSnapshot {
	file := &declarationFileSnapshot{identity: identity, digest: digest, lines: lines}
	for index, line := range lines {
		if !line.Active || !strings.HasPrefix(strings.TrimSpace(line.Text), "@") {
			continue
		}
		file.headers = append(file.headers, index)
		if strings.HasPrefix(line.Text, "@") {
			file.rawHeaders = append(file.rawHeaders, index)
		}
	}
	return file
}

func nextHeaderIndex(index, count int, headers []int) int {
	position := sort.SearchInts(headers, index+1)
	if position < len(headers) {
		return headers[position]
	}
	return count
}

// FunctionSnapshot binds a unique function header to a complete source file.
// Its private file data cannot be modified by callers.
type FunctionSnapshot struct {
	catalog       *DeclarationCatalog
	file          *declarationFileSnapshot
	header        Header
	policy        policy.NamePolicy
	end           int
	catalogEnd    int
	standalone    bool
	identityBound bool
}

type eventOccurrenceIndex struct {
	occurrences []FunctionSnapshot
	byIdentity  map[string]int
	byStatement map[uint64]int
}

func (c *DeclarationCatalog) InspectFunctionSnapshot(name string) (FunctionSnapshot, bool) {
	if c == nil {
		return FunctionSnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var ok bool
	name, ok = c.namePolicy.Normalize(policy.NameFunctions, name)
	if !ok || name == "" || c.reader == nil || c.incomplete || c.counts[name] != 1 || c.blocked[name] || !c.headersMatchLocked() {
		return FunctionSnapshot{}, false
	}
	identity, definition, found := c.uniqueDefinitionLocked(name)
	if !found || definition.ambiguous || definition.id == 0 {
		return FunctionSnapshot{}, false
	}
	file := c.snapshotFileLocked(identity)
	return c.functionSnapshotLocked(file, definition)
}

// InspectEventSnapshot binds one event definition to its source identity.
func (c *DeclarationCatalog) InspectEventSnapshot(name, identity string) (FunctionSnapshot, bool) {
	if identity == "" {
		return FunctionSnapshot{}, false
	}
	return c.inspectEventSnapshot(name, identity, 0)
}

// InspectEventStatementSnapshot identifies the event occurrence by an active source statement.
func (c *DeclarationCatalog) InspectEventStatementSnapshot(name string, statement uint64) (FunctionSnapshot, bool) {
	if statement == 0 {
		return FunctionSnapshot{}, false
	}
	return c.inspectEventSnapshot(name, "", statement)
}

func (c *DeclarationCatalog) inspectEventSnapshot(name, identity string, statement uint64) (FunctionSnapshot, bool) {
	if c == nil {
		return FunctionSnapshot{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	name, ok := c.namePolicy.Normalize(policy.NameFunctions, name)
	if !ok || c.reader == nil || c.incomplete || c.blocked[name] || !c.headersMatchLocked() {
		return FunctionSnapshot{}, false
	}
	switch name {
	case "EVENTFIRST", "EVENTTRAIN", "EVENTSHOP", "EVENTBUY", "EVENTCOM", "EVENTTURNEND", "EVENTCOMEND", "EVENTEND", "EVENTLOAD":
	default:
		return FunctionSnapshot{}, false
	}
	if c.snapshot != nil {
		if c.eventIndexes == nil {
			c.eventIndexes = make(map[string]*eventOccurrenceIndex)
		}
		index := c.eventIndexes[name]
		if index == nil {
			index = c.indexEventOccurrencesLocked(name)
			c.eventIndexes[name] = index
		}
		if identity != "" {
			position, found := index.byIdentity[identity]
			if found && position >= 0 {
				return index.occurrences[position], true
			}
			return FunctionSnapshot{}, false
		}
		position, found := index.byStatement[statement]
		if found && position >= 0 {
			return index.occurrences[position], true
		}
		return FunctionSnapshot{}, false
	}
	var match FunctionSnapshot
	for filename, entry := range c.files {
		for _, definition := range entry.definitions {
			if definition.name != name || definition.ambiguous || definition.id == 0 {
				continue
			}
			file := c.snapshotFileLocked(filename)
			snapshot, valid := c.functionSnapshotLocked(file, definition)
			if !valid {
				continue
			}
			snapshot.identityBound = true
			if identity != "" {
				if fmt.Sprintf("%s:%d:%s", filename, snapshot.header.Line, strings.TrimSpace(snapshot.header.Text)) == identity {
					return snapshot, true
				}
				continue
			}
			for _, line := range snapshot.file.lines[snapshot.header.Index+1 : snapshot.end] {
				if line.ID != statement {
					continue
				}
				if match.file != nil || !line.Active || line.Ambiguous {
					return FunctionSnapshot{}, false
				}
				match = snapshot
			}
		}
	}
	return match, match.file != nil
}

func (c *DeclarationCatalog) indexEventOccurrencesLocked(name string) *eventOccurrenceIndex {
	index := &eventOccurrenceIndex{byIdentity: make(map[string]int), byStatement: make(map[uint64]int)}
	for filename, entry := range c.files {
		for _, definition := range entry.definitions {
			if definition.name != name || definition.ambiguous || definition.id == 0 {
				continue
			}
			snapshot, valid := c.functionSnapshotLocked(c.snapshotFileLocked(filename), definition)
			if !valid {
				continue
			}
			snapshot.identityBound = true
			position := len(index.occurrences)
			index.occurrences = append(index.occurrences, snapshot)
			identity := fmt.Sprintf("%s:%d:%s", filename, snapshot.header.Line, strings.TrimSpace(snapshot.header.Text))
			if _, exists := index.byIdentity[identity]; !exists {
				index.byIdentity[identity] = position
			}
			for _, line := range snapshot.file.lines[snapshot.header.Index+1 : snapshot.end] {
				if line.ID == 0 {
					continue
				}
				if _, exists := index.byStatement[line.ID]; exists || !line.Active || line.Ambiguous {
					index.byStatement[line.ID] = -1
				} else {
					index.byStatement[line.ID] = position
				}
			}
		}
	}
	return index
}

func (c *DeclarationCatalog) functionSnapshotLocked(file *declarationFileSnapshot, definition forSourceCatalogDefinition) (FunctionSnapshot, bool) {
	if file == nil || definition.line < 0 || definition.line >= len(file.lines) {
		return FunctionSnapshot{}, false
	}
	line := file.lines[definition.line]
	if !line.Active || line.Ambiguous || line.ConditionalDepth != 0 || line.ID != definition.id || line.Text != definition.text {
		return FunctionSnapshot{}, false
	}
	header := Header{File: file.identity, Index: definition.line, ID: line.ID, Line: line.Line, EndLine: line.EndLine, Text: line.Text, Name: definition.name, Possible: append([]string(nil), definition.possible...), Ambiguous: definition.ambiguous}
	end := nextHeaderIndex(definition.line, len(file.lines), file.headers)
	catalogEnd := nextHeaderIndex(definition.line, len(file.lines), file.rawHeaders)
	return FunctionSnapshot{catalog: c, file: file, header: header, policy: c.namePolicy, end: end, catalogEnd: catalogEnd}, true
}

// InspectFileFunctionSnapshot owns a copy of a complete file and applies the
// local function-uniqueness rule without requiring a project catalog.
func InspectFileFunctionSnapshot(identity string, lines []Line, name string, names policy.NamePolicy) (FunctionSnapshot, bool) {
	if identity == "" || len(lines) == 0 {
		return FunctionSnapshot{}, false
	}
	wanted, ok := names.Normalize(policy.NameFunctions, name)
	if !ok || wanted == "" {
		return FunctionSnapshot{}, false
	}
	ids := make(map[uint64]bool, len(lines))
	for _, line := range lines {
		if line.ID == 0 {
			continue
		}
		if ids[line.ID] {
			return FunctionSnapshot{}, false
		}
		ids[line.ID] = true
	}
	headerIndex, count := -1, 0
	for index, line := range lines {
		text := strings.TrimSpace(line.Text)
		if !line.Active || len(text) <= 1 || text[0] != '@' {
			continue
		}
		raw, _, parsed := syntax.SignatureHeader(text)
		if normalized, known := names.NormalizeDefinition(policy.NameFunctions, raw); parsed && known && normalized == wanted {
			headerIndex, count = index, count+1
		}
	}
	if count != 1 {
		return FunctionSnapshot{}, false
	}
	copyLines := append([]Line(nil), lines...)
	file := makeDeclarationFileSnapshot(identity, declarationFileDigest(identity, copyLines), copyLines)
	line := copyLines[headerIndex]
	header := Header{File: identity, Index: headerIndex, ID: line.ID, Line: line.Line, EndLine: line.EndLine, Text: line.Text, Name: wanted, Ambiguous: line.Ambiguous}
	end := nextHeaderIndex(headerIndex, len(copyLines), file.headers)
	catalogEnd := nextHeaderIndex(headerIndex, len(copyLines), file.rawHeaders)
	return FunctionSnapshot{file: file, header: header, policy: names, end: end, catalogEnd: catalogEnd, standalone: true}, true
}

func (c *DeclarationCatalog) snapshotFileLocked(identity string) *declarationFileSnapshot {
	if c.snapshot != nil {
		if !c.snapshotUsableLocked() {
			return nil
		}
		if cached := c.snapshotFiles[identity]; cached != nil {
			return cached
		}
		stored, known := c.files[identity]
		if !known {
			return nil
		}
		indexed, known := c.sourceIndex.fileView(stored.index)
		if !known || indexed.Identity != identity || stored.sourceDigest == "" {
			return nil
		}
		file := makeDeclarationFileSnapshot(identity, stored.sourceDigest, indexed.Lines)
		if c.snapshotFiles == nil {
			c.snapshotFiles = make(map[string]*declarationFileSnapshot)
		}
		c.snapshotFiles[identity] = file
		return file
	}
	lines, digest, ok := c.loadFileLocked(identity)
	if !ok {
		return nil
	}
	file := makeDeclarationFileSnapshot(identity, digest, lines)
	return file
}

func (s FunctionSnapshot) Valid() bool {
	if s.file == nil || s.header.Name == "" {
		return false
	}
	if s.standalone {
		return s.file.identity != "" && s.file.digest != "" && s.header.Index >= 0 && s.header.Index < len(s.file.lines)
	}
	if s.catalog == nil || s.header.ID == 0 {
		return false
	}
	c := s.catalog
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.incomplete || c.namePolicy.Revision() != s.policy.Revision() || (!s.identityBound && c.counts[s.header.Name] != 1) || c.blocked[s.header.Name] || !c.headersMatchLocked() {
		return false
	}
	file, found := c.files[s.file.identity]
	if !found || file.sourceDigest != s.file.digest {
		return false
	}
	if c.snapshot != nil {
		return c.snapshotUsableLocked()
	}
	_, digest, ok := c.loadFileLocked(s.file.identity)
	return ok && digest == s.file.digest
}

func (s FunctionSnapshot) Identity() string {
	if s.file == nil {
		return ""
	}
	return s.file.identity
}
func (s FunctionSnapshot) Digest() string {
	if s.file == nil {
		return ""
	}
	return s.file.digest
}
func (s FunctionSnapshot) Policy() policy.NamePolicy { return s.policy }
func (s FunctionSnapshot) Header() Header            { return cloneHeader(s.header) }
func (s FunctionSnapshot) IsStandalone() bool        { return s.standalone }
func (s FunctionSnapshot) Lines() []Line {
	if s.file == nil {
		return nil
	}
	return append([]Line(nil), s.file.lines...)
}
func (s FunctionSnapshot) Statement(id uint64) (Line, bool) {
	return s.statement(id, s.end)
}

// CatalogStatement uses the raw header boundary, as CatalogBody does.
func (s FunctionSnapshot) CatalogStatement(id uint64) (Line, bool) {
	return s.statement(id, s.catalogEnd)
}

func (s FunctionSnapshot) statement(id uint64, end int) (Line, bool) {
	if id == 0 || s.file == nil || s.header.Index < 0 || s.header.Index > end || end > len(s.file.lines) {
		return Line{}, false
	}
	for _, line := range s.file.lines[s.header.Index:end] {
		if line.ID == id {
			return line, true
		}
	}
	return Line{}, false
}

func (s FunctionSnapshot) Body() []Line {
	if s.file == nil || s.header.Index < 0 || s.header.Index > s.end || s.end > len(s.file.lines) {
		return nil
	}
	return append([]Line(nil), s.file.lines[s.header.Index:s.end]...)
}
func (s FunctionSnapshot) CatalogBody() []Line {
	if s.file == nil || s.header.Index < 0 || s.header.Index > s.catalogEnd || s.catalogEnd > len(s.file.lines) {
		return nil
	}
	return append([]Line(nil), s.file.lines[s.header.Index:s.catalogEnd]...)
}
