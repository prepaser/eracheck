package source

import (
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type DeclarationCatalog struct {
	namePolicy          pkpolicy.NamePolicy
	binarySave          uint8
	spCharacters        uint8
	functionNamesOpaque bool
	builtinOverrideKey  string
	mu                  sync.Mutex
	// reader remains live to detect post-compile mutations.
	sourceIndex         *Catalog
	reader              Reader
	snapshot            *forSourceSnapshotReader
	digest              string
	sourceDigest        string
	files               map[string]forSourceCatalogFile
	counts              map[string]int
	blocked             map[string]bool
	constants           map[string][]forSourceConstDefinition
	arrays              map[string][]forSourceArrayDefinition
	globals             map[string][]forSourceGlobalDefinition
	globalCounts        map[string]int
	incomplete          bool
	shadow              FunctionShadowAuthority
	shadowReady         bool
	shadowOK            bool
	snapshotFiles       map[string]*declarationFileSnapshot
	functionDefinitions map[string]forSourceCatalogDefinition
	eventIndexes        map[string]*eventOccurrenceIndex
}

type forSourceConstDefinition struct {
	file            string
	line            int
	sourceLine      uint32
	sourceEndLine   uint32
	id              uint64
	scope           string
	name            string
	value           pkvalue.Value
	source          string
	digest          string
	ownerLine       int
	ownerID         uint64
	ownerSourceLine uint32
	ownerEndLine    uint32
	ownerDigest     string
	ambiguous       bool
}

type ConstDeclarationAuthority struct {
	sourceAuthority DeclarationAuthority
	catalogDigest   string
	file            string
	line            int
	sourceLine      uint32
	sourceEndLine   uint32
	id              uint64
	scope           string
	name            string
	value           pkvalue.Value
	sourceDigest    string
	ownerLine       int
	ownerID         uint64
	ownerSourceLine uint32
	ownerEndLine    uint32
	ownerDigest     string
	seal            string
}

type forSourceCatalogFile struct {
	index        int
	headerDigest string
	sourceDigest string
	definitions  []forSourceCatalogDefinition
}

type forSourceSnapshotReader struct {
	catalog             *Catalog
	policyRevision      string
	builtinNames        []string
	builtinKey          string
	functionNamesOpaque bool
	binarySave          uint8
	spCharacters        uint8
}

type forSourceCatalogDefinition struct {
	file      string
	line      int
	name      string
	possible  []string
	id        uint64
	text      string
	ambiguous bool
}

func sourceConstDeclaration(definition forSourceConstDefinition) Declaration {
	return Declaration{
		Kind: DeclarationConst, File: definition.file, Index: definition.line,
		Line: definition.line, EndLine: definition.sourceEndLine, ID: definition.id,
		OwnerLine: definition.ownerLine, OwnerID: definition.ownerID,
		OwnerSourceLine: definition.ownerSourceLine, OwnerEndLine: definition.ownerEndLine,
		OwnerDigest: definition.ownerDigest, Scope: definition.scope, Name: definition.name,
		Source: definition.source, Digest: definition.digest, Ambiguous: definition.ambiguous,
		StringType: definition.value.Kind == pkvalue.StringKind,
		Value:      definition.value,
	}
}

func binarySaveMode(reader Reader) uint8 {
	config, ok := reader.(interface{ BinarySaveEnabled() (bool, bool) })
	if !ok {
		return 0
	}
	enabled, known := config.BinarySaveEnabled()
	if !known {
		return 0
	}
	if enabled {
		return 2
	}
	return 1
}

func spCharactersMode(reader Reader) uint8 {
	config, ok := reader.(interface{ SPCharactersEnabled() (bool, bool) })
	if !ok {
		return 0
	}
	enabled, known := config.SPCharactersEnabled()
	if !known {
		return 0
	}
	if enabled {
		return 2
	}
	return 1
}

func (r *forSourceSnapshotReader) SPCharactersEnabled() (bool, bool) {
	return r.spCharacters == 2, r.spCharacters != 0
}

func (c *DeclarationCatalog) SPCharactersEnabled() (bool, bool) {
	if c == nil {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reader == nil || c.spCharacters == 0 || spCharactersMode(c.reader) != c.spCharacters {
		return false, false
	}
	return c.spCharacters == 2, true
}

func (r *forSourceSnapshotReader) BinarySaveEnabled() (bool, bool) {
	return r.binarySave == 2, r.binarySave != 0
}

func functionNamesOpaque(reader Reader) bool {
	opaque, ok := reader.(interface{ FunctionNamesOpaque() bool })
	return ok && opaque.FunctionNamesOpaque()
}

func CompileDeclarationSnapshot(reader Reader, policies ...pkpolicy.NamePolicy) *DeclarationCatalog {
	if reader == nil || reader.FileCount() == 0 {
		return nil
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	index := Compile(reader, policy)
	if index == nil {
		return nil
	}
	snapshot := &forSourceSnapshotReader{catalog: index, policyRevision: policy.Revision(), builtinNames: builtinOverrides(reader), functionNamesOpaque: functionNamesOpaque(reader), binarySave: binarySaveMode(reader), spCharacters: spCharactersMode(reader)}
	snapshot.builtinKey = overrideKey(snapshot.builtinNames)
	catalog := compileDeclarations(snapshot, index, policy)
	if catalog == nil {
		return nil
	}
	catalog.snapshot = snapshot
	return catalog
}

func CompileDeclarations(reader Reader, policies ...pkpolicy.NamePolicy) *DeclarationCatalog {
	if reader == nil || reader.FileCount() == 0 {
		return nil
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	return compileDeclarations(reader, nil, policy)
}

func compileDeclarations(reader Reader, sourceIndex *Catalog, policy pkpolicy.NamePolicy) *DeclarationCatalog {
	if reader == nil || reader.FileCount() == 0 {
		return nil
	}
	catalog := &DeclarationCatalog{
		namePolicy: policy, builtinOverrideKey: builtinOverridesKey(reader), binarySave: binarySaveMode(reader), spCharacters: spCharactersMode(reader), functionNamesOpaque: functionNamesOpaque(reader),
		reader: reader, files: make(map[string]forSourceCatalogFile, reader.FileCount()),
		counts: map[string]int{}, blocked: map[string]bool{}, constants: map[string][]forSourceConstDefinition{}, arrays: map[string][]forSourceArrayDefinition{}, globals: map[string][]forSourceGlobalDefinition{}, globalCounts: map[string]int{},
	}
	identities := make([]string, reader.FileCount())
	headerDigests := make([]string, reader.FileCount())
	sourceDigests := make([]string, reader.FileCount())
	for file := range reader.FileCount() {
		identity := reader.FileIdentity(file)
		lineCount := reader.FileLineCount(file)
		if identity == "" || lineCount < 0 {
			return nil
		}
		if _, duplicate := catalog.files[identity]; duplicate {
			return nil
		}
		ids := make(map[uint64]bool, lineCount)
		guarded := false
		for line := range lineCount {
			current := reader.FileLine(file, line)
			guarded = guarded || current.GuardRole != GuardNone
			if current.ID != 0 {
				if ids[current.ID] {
					return nil
				}
				ids[current.ID] = true
			} else if sourceCatalogLineRequiresID(current) {
				return nil
			}
		}
		if sourceIndex == nil && guarded {
			lines := make([]Line, lineCount)
			for line := range lineCount {
				lines[line] = reader.FileLine(file, line)
			}
			if !validateGuardRegions(reader, file, lines) {
				return nil
			}
		}
		definitions, digest, incomplete, blocked := readForSourceHeaders(lineCount, func(line int) Line {
			return reader.FileLine(file, line)
		}, policy)
		for index := range definitions {
			definitions[index].file = identity
		}
		catalog.incomplete = catalog.incomplete || incomplete
		for name := range blocked {
			catalog.blocked[name] = true
		}
		for _, definition := range definitions {
			if definition.name != "" {
				catalog.counts[definition.name]++
			}
		}
		globalFile := strings.HasSuffix(strings.ToLower(identity), ".erh")
		constDefinitions := readForSourceConstants(lineCount, func(line int) Line {
			return reader.FileLine(file, line)
		}, policy, globalFile)
		constEvidence := make(map[string][]ConstDeclarationEvidence)
		for index := range constDefinitions {
			definition := &constDefinitions[index]
			definition.file = identity
			catalog.constants[forSourceConstKey(definition.scope, definition.name)] = append(catalog.constants[forSourceConstKey(definition.scope, definition.name)], *definition)
			constEvidence[definition.scope] = append(constEvidence[definition.scope], ConstDeclarationEvidence{
				Identity: identity + ":" + strconv.Itoa(int(definition.sourceLine)), Source: definition.source,
				SHA256: definition.digest, Name: definition.name, Value: definition.value.Min,
			})
		}
		for _, definition := range readForSourceArrays(lineCount, func(line int) Line {
			return reader.FileLine(file, line)
		}, policy, globalFile, constEvidence) {
			definition.file = identity
			definition.ambiguous = definition.ambiguous || catalog.binarySave != 2 && sourceNeedsBinarySave(definition.source, len(definition.dimensions))
			key := forSourceConstKey(definition.scope, definition.name)
			catalog.arrays[key] = append(catalog.arrays[key], definition)
		}
		for _, definition := range readForSourceGlobals(lineCount, func(line int) Line {
			return reader.FileLine(file, line)
		}, policy, globalFile) {
			definition.file = identity
			definition.ambiguous = definition.ambiguous || catalog.binarySave != 2 && sourceNeedsBinarySave(definition.source, sourceDimensionCount(definition.source))
			key := sourceGlobalDeclarationKey(definition.file, definition.line, definition.name, definition.source)
			catalog.globals[key] = append(catalog.globals[key], definition)
			catalog.globalCounts[definition.name]++
		}
		catalog.files[identity] = forSourceCatalogFile{
			index: file, headerDigest: digest, definitions: definitions,
		}
		identities[file], headerDigests[file], sourceDigests[file] = identity, digest, digestForSourceReader(identity, lineCount, func(line int) Line {
			return reader.FileLine(file, line)
		})
		fileSnapshot := catalog.files[identity]
		fileSnapshot.sourceDigest = sourceDigests[file]
		catalog.files[identity] = fileSnapshot
	}
	catalog.digest = digestDeclarationCatalog(identities, headerDigests, policy.Revision(), strconv.Itoa(int(catalog.binarySave)), strconv.Itoa(int(catalog.spCharacters)), strconv.FormatBool(catalog.functionNamesOpaque), catalog.builtinOverrideKey)
	catalog.sourceDigest = digestDeclarationCatalog(identities, sourceDigests, policy.Revision(), strconv.Itoa(int(catalog.binarySave)), strconv.Itoa(int(catalog.spCharacters)), strconv.FormatBool(catalog.functionNamesOpaque), catalog.builtinOverrideKey)
	if sourceIndex == nil {
		sourceIndex = Compile(reader, policy)
	}
	if sourceIndex == nil || sourceIndex.SourceDigest() != catalog.sourceDigest {
		return nil
	}
	catalog.sourceIndex = sourceIndex
	return catalog
}

func sourceCatalogLineRequiresID(current Line) bool {
	if !current.Active {
		return false
	}
	text := strings.TrimSpace(current.Text)
	if text == "" {
		return false
	}
	if text[0] == '@' {
		return true
	}
	command, _ := declarationCommand(text)
	switch command {
	case "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
		return true
	default:
		return false
	}
}

func readForSourceConstants(count int, lineAt func(int) Line, policy pkpolicy.NamePolicy, globalFile bool) []forSourceConstDefinition {
	definitions := make([]forSourceConstDefinition, 0)
	scope := ""
	var region sourceDeclarationRegion
	ownerLine := -1
	var ownerID uint64
	var ownerSourceLine, ownerEndLine uint32
	ownerDigest := ""
	for line := range count {
		current := lineAt(line)
		if header, found := sourceHeaderDefinition(current, line, policy); found {
			region.reset()
			ownerLine, ownerID, ownerSourceLine, ownerEndLine, ownerDigest = line, current.ID, current.Line, current.EndLine, TextDigest(current.Text)
			if header.ambiguous || header.name == "" {
				scope = "\x00ambiguous"
			} else {
				scope = header.name
			}
			continue
		}
		if !region.accepts(current, scope, globalFile) {
			continue
		}
		definition, found := sourceConstDefinition(current, line, scope, policy)
		if found {
			definition.ambiguous = definition.ambiguous || region.ambiguous
			definition.ownerLine, definition.ownerID = ownerLine, ownerID
			definition.ownerSourceLine, definition.ownerEndLine, definition.ownerDigest = ownerSourceLine, ownerEndLine, ownerDigest
			definitions = append(definitions, definition)
		}
	}
	return definitions
}

func sourceConstDefinition(current Line, line int, scope string, policy pkpolicy.NamePolicy) (forSourceConstDefinition, bool) {
	text := strings.TrimSpace(current.Text)
	if !current.Active || text == "" || text[0] != '#' {
		return forSourceConstDefinition{}, false
	}
	command, rest := declarationCommand(text)
	if command != "#DIM" && command != "#DIMS" {
		return forSourceConstDefinition{}, false
	}
	name, value, known := singleConstValue(rest, command == "#DIMS", policy)
	if !known {
		return forSourceConstDefinition{}, false
	}
	return forSourceConstDefinition{line: line, sourceLine: current.Line, sourceEndLine: current.EndLine, id: current.ID, scope: scope, name: name, value: value, source: current.Text, digest: TextDigest(current.Text), ambiguous: sourceSharpAmbiguous(current.Text) || scope == "\x00ambiguous" || current.Ambiguous || current.ConditionalDepth != 0}, true
}

func constDeclarationSeal(authority ConstDeclarationAuthority) string {
	hash := newSummaryHash()
	writeSummaryHashString(hash, authority.catalogDigest)
	writeSummaryHashString(hash, authority.file)
	writeSummaryHashString(hash, strconv.Itoa(authority.line))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.sourceLine), 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.sourceEndLine), 10))
	writeSummaryHashString(hash, strconv.FormatUint(authority.id, 10))
	writeSummaryHashString(hash, authority.scope)
	writeSummaryHashString(hash, authority.name)
	writeSummaryHashString(hash, strconv.Itoa(int(authority.value.Kind)))
	writeSummaryHashString(hash, strconv.Itoa(authority.value.Min))
	writeSummaryHashString(hash, strconv.Itoa(authority.value.Max))
	writeSummaryHashString(hash, authority.value.Text)
	writeSummaryHashString(hash, authority.sourceDigest)
	writeSummaryHashString(hash, strconv.Itoa(authority.ownerLine))
	writeSummaryHashString(hash, strconv.FormatUint(authority.ownerID, 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerSourceLine), 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerEndLine), 10))
	writeSummaryHashString(hash, authority.ownerDigest)
	return hex.EncodeToString(hash.Sum(nil))
}

func readForSourceHeaders(count int, lineAt func(int) Line, policies ...pkpolicy.NamePolicy) ([]forSourceCatalogDefinition, string, bool, map[string]bool) {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	definitions := make([]forSourceCatalogDefinition, 0)
	blocked := map[string]bool{}
	incomplete := false
	hash := newSummaryHash()
	for line := range count {
		current := lineAt(line)
		definition, found := sourceHeaderDefinition(current, line, policy)
		if !found {
			continue
		}
		if definition.name == "" {
			if len(definition.possible) == 0 {
				incomplete = true
			}
		} else if definition.ambiguous {
			blocked[definition.name] = true
		}
		for _, name := range definition.possible {
			blocked[name] = true
		}
		writeForSourceHeader(hash, definition)
		definitions = append(definitions, definition)
	}
	return definitions, hex.EncodeToString(hash.Sum(nil)), incomplete, blocked
}

func sourceHeaderDefinition(current Line, line int, policies ...pkpolicy.NamePolicy) (forSourceCatalogDefinition, bool) {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	text := strings.TrimSpace(current.Text)
	if !current.Active || text == "" || text[0] != '@' {
		return forSourceCatalogDefinition{}, false
	}
	name, _, ok := syntax.SignatureHeader(text)
	definition := forSourceCatalogDefinition{
		line: line, id: current.ID, text: current.Text,
		ambiguous: current.Ambiguous || current.ConditionalDepth != 0 || current.ID == 0,
	}
	if ok {
		definition.name, _ = policy.NormalizeDefinition(pkpolicy.NameFunctions, name)
		if definition.name == "" {
			definition.possible = policy.DefinitionAliases(name)
		}
	}
	return definition, true
}

func writeForSourceHeader(hash *summaryHash, definition forSourceCatalogDefinition) {
	writeSummaryHashString(hash, strconv.Itoa(definition.line))
	writeSummaryHashString(hash, strconv.FormatUint(definition.id, 10))
	writeSummaryHashString(hash, definition.name)
	for _, name := range definition.possible {
		writeSummaryHashString(hash, name)
	}
	writeSummaryHashString(hash, definition.text)
	writeSummaryHashString(hash, strconv.FormatBool(definition.ambiguous))
}

func declarationFileDigest(identity string, lines []Line) string {
	return digestForSourceReader(identity, len(lines), func(index int) Line { return lines[index] })
}

func digestForSourceReader(identity string, count int, lineAt func(int) Line) string {
	hash := newSummaryHash()
	writeSummaryHashString(hash, identity)
	for index := range count {
		line := lineAt(index)
		writeSummaryHashString(hash, strconv.FormatUint(line.ID, 10))
		writeSummaryHashString(hash, strconv.FormatUint(uint64(line.Line), 10))
		writeSummaryHashString(hash, strconv.FormatUint(uint64(line.EndLine), 10))
		writeSummaryHashString(hash, line.Text)
		writeSummaryHashString(hash, strconv.FormatBool(line.Active))
		writeSummaryHashString(hash, strconv.FormatBool(line.Ambiguous))
		writeSummaryHashString(hash, strconv.FormatUint(uint64(line.ConditionalDepth), 10))
		writeSummaryHashString(hash, strconv.FormatBool(line.ConditionalOnly))
		writeSummaryHashString(hash, strconv.FormatBool(line.DeclarationFree))
		if line.GuardRole != GuardNone {
			writeSummaryHashString(hash, "guard")
			writeSummaryHashString(hash, strconv.FormatUint(uint64(line.GuardRole), 10))
			writeSummaryHashString(hash, strconv.FormatBool(line.GuardDebug))
			writeSummaryHashString(hash, strconv.FormatUint(uint64(line.GuardGroup), 10))
		}
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func digestDeclarationCatalog(identities, digests []string, policies ...string) string {
	hash := newSummaryHash()
	for _, value := range policies {
		writeSummaryHashString(hash, value)
	}
	writeSummaryHashString(hash, strconv.Itoa(len(identities)))
	for index := range identities {
		writeSummaryHashString(hash, identities[index])
		writeSummaryHashString(hash, digests[index])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func (r *forSourceSnapshotReader) FunctionNamesOpaque() bool { return r.functionNamesOpaque }
func (r *forSourceSnapshotReader) FileCount() int {
	if r == nil || r.catalog == nil {
		return 0
	}
	return r.catalog.FileCount()
}

func (r *forSourceSnapshotReader) FileIdentity(file int) string {
	if r == nil || r.catalog == nil {
		return ""
	}
	return r.catalog.FileIdentity(file)
}

func (r *forSourceSnapshotReader) FileLineCount(file int) int {
	if r == nil || r.catalog == nil {
		return -1
	}
	return r.catalog.FileLineCount(file)
}

func (r *forSourceSnapshotReader) FileLine(file, line int) Line {
	if r == nil || r.catalog == nil {
		return Line{}
	}
	current := r.catalog.FileLine(file, line)
	return current
}

func (c *DeclarationCatalog) snapshotUsableLocked() bool {
	return c != nil && c.snapshot != nil && c.sourceIndex != nil && c.reader == c.snapshot &&
		c.namePolicy.Revision() == c.snapshot.policyRevision && c.sourceIndex.PolicyRevision() == c.snapshot.policyRevision &&
		c.functionNamesOpaque == c.snapshot.functionNamesOpaque
}

func (c *DeclarationCatalog) HasPrivateSnapshot() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotUsableLocked()
}

func (c *DeclarationCatalog) IssueConstDeclaration(scope, name string, value pkvalue.Value) (ConstDeclarationAuthority, bool) {
	if c == nil || !c.namePolicy.ForSourceNamesKnown() || c.reader == nil {
		return ConstDeclarationAuthority{}, false
	}
	normalizedScope := scope
	if normalizedScope != "" {
		var ok bool
		normalizedScope, ok = c.namePolicy.Normalize(pkpolicy.NameFunctions, normalizedScope)
		if !ok {
			return ConstDeclarationAuthority{}, false
		}
	}
	var ok bool
	name, ok = c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	if !ok || name == "" {
		return ConstDeclarationAuthority{}, false
	}
	c.mu.Lock()
	declarations := c.constants[forSourceConstKey(normalizedScope, name)]
	if len(declarations) != 1 || len(c.arrays[forSourceConstKey(normalizedScope, name)]) != 1 || declarations[0].ambiguous || declarations[0].value != value || c.reader == nil {
		c.mu.Unlock()
		return ConstDeclarationAuthority{}, false
	}
	definition := declarations[0]
	var sourceAuthority DeclarationAuthority
	if c.sourceIndex != nil {
		var sourceOK bool
		sourceAuthority, sourceOK = c.sourceIndex.IssueDeclaration(sourceConstDeclaration(definition))
		if !sourceOK {
			c.mu.Unlock()
			return ConstDeclarationAuthority{}, false
		}
	}
	authority := ConstDeclarationAuthority{sourceAuthority: sourceAuthority, catalogDigest: c.digest, file: definition.file, line: definition.line, sourceLine: definition.sourceLine, sourceEndLine: definition.sourceEndLine, id: definition.id, scope: definition.scope, name: definition.name, value: definition.value, sourceDigest: definition.digest, ownerLine: definition.ownerLine, ownerID: definition.ownerID, ownerSourceLine: definition.ownerSourceLine, ownerEndLine: definition.ownerEndLine, ownerDigest: definition.ownerDigest}
	authority.seal = constDeclarationSeal(authority)
	c.mu.Unlock()
	return authority, true
}

func (authority ConstDeclarationAuthority) valid(c *DeclarationCatalog, scope, name string, value pkvalue.Value) bool {
	if c == nil || authority.seal == "" || authority.seal != constDeclarationSeal(authority) || authority.catalogDigest != c.digest || authority.value != value {
		return false
	}
	normalizedScope, ok := c.namePolicy.Normalize(pkpolicy.NameFunctions, scope)
	if scope == "" {
		normalizedScope = ""
	} else if !ok {
		return false
	}
	normalizedName, ok := c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	if !ok || authority.scope != normalizedScope || authority.name != normalizedName {
		return false
	}
	c.mu.Lock()
	declarations := c.constants[forSourceConstKey(authority.scope, authority.name)]
	if len(declarations) != 1 || declarations[0].ambiguous {
		c.mu.Unlock()
		return false
	}
	definition := declarations[0]
	if c.sourceIndex != nil && !authority.sourceAuthority.Valid(sourceConstDeclaration(definition)) {
		c.mu.Unlock()
		return false
	}
	file, fileOK := c.files[authority.file]
	if c.reader == nil || !fileOK || c.reader.FileIdentity(file.index) != authority.file || definition.file != authority.file || definition.line != authority.line || definition.sourceLine != authority.sourceLine || definition.sourceEndLine != authority.sourceEndLine || definition.id != authority.id || definition.source != "" && TextDigest(definition.source) != authority.sourceDigest {
		c.mu.Unlock()
		return false
	}
	current := c.reader.FileLine(file.index, authority.line)
	if !current.Active || current.Ambiguous || current.ConditionalDepth != 0 || current.ID != authority.id || current.Line != authority.sourceLine || current.EndLine != authority.sourceEndLine || TextDigest(current.Text) != authority.sourceDigest {
		c.mu.Unlock()
		return false
	}
	if authority.ownerLine >= 0 {
		header := c.reader.FileLine(file.index, authority.ownerLine)
		if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 || header.Line != authority.ownerSourceLine || header.EndLine != authority.ownerEndLine {
			c.mu.Unlock()
			return false
		}
		definition, found := sourceHeaderDefinition(header, authority.ownerLine, c.namePolicy)
		if !found || definition.id != authority.ownerID || definition.ambiguous || definition.name != authority.scope || TextDigest(header.Text) != authority.ownerDigest {
			c.mu.Unlock()
			return false
		}
	}
	c.mu.Unlock()
	return true
}

func (c *DeclarationCatalog) headersMatchLocked() bool {
	if c == nil || c.reader == nil || (binarySaveMode(c.reader) != c.binarySave || spCharactersMode(c.reader) != c.spCharacters || functionNamesOpaque(c.reader) != c.functionNamesOpaque || builtinOverridesKey(c.reader) != c.builtinOverrideKey) || len(c.files) == 0 {
		return false
	}
	if c.snapshot != nil {
		return c.snapshotUsableLocked()
	}
	anyIncomplete := false
	for identity, file := range c.files {
		incomplete, ok := c.fileHeadersMatchLocked(identity, file)
		if !ok {
			return false
		}
		anyIncomplete = anyIncomplete || incomplete
	}
	return anyIncomplete == c.incomplete
}

func (c *DeclarationCatalog) fileHeadersMatchLocked(identity string, file forSourceCatalogFile) (bool, bool) {
	if c.snapshot != nil {
		return c.incomplete, c.snapshotUsableLocked() && file.index >= 0 && file.index < c.snapshot.FileCount() &&
			c.snapshot.FileIdentity(file.index) == identity
	}
	if file.index < 0 || file.index >= c.reader.FileCount() || c.reader.FileIdentity(file.index) != identity {
		return false, false
	}
	count := c.reader.FileLineCount(file.index)
	if count < 0 {
		return false, false
	}
	ids := make(map[uint64]bool, count)
	for line := range count {
		current := c.reader.FileLine(file.index, line)
		if current.ID == 0 {
			if sourceCatalogLineRequiresID(current) {
				return false, false
			}
			continue
		}
		if ids[current.ID] {
			return false, false
		}
		ids[current.ID] = true
	}
	_, digest, incomplete, _ := readForSourceHeaders(count, func(line int) Line {
		return c.reader.FileLine(file.index, line)
	}, c.namePolicy)
	return incomplete, digest == file.headerDigest
}

func (c *DeclarationCatalog) uniqueDefinitionLocked(name string) (string, forSourceCatalogDefinition, bool) {
	var found forSourceCatalogDefinition
	for _, file := range c.files {
		for _, definition := range file.definitions {
			if definition.name != name {
				continue
			}
			if found.name != "" {
				return "", forSourceCatalogDefinition{}, false
			}
			found = definition
		}
	}
	return found.file, found, found.name != ""
}

func (c *DeclarationCatalog) loadFileLocked(identity string) ([]Line, string, bool) {
	file, ok := c.files[identity]
	if !ok || c.reader == nil {
		return nil, "", false
	}
	if c.snapshot != nil {
		if !c.snapshotUsableLocked() || file.index < 0 || file.index >= c.snapshot.FileCount() ||
			c.snapshot.FileIdentity(file.index) != identity {
			return nil, "", false
		}
		count := c.snapshot.FileLineCount(file.index)
		if count < 0 || file.sourceDigest == "" {
			return nil, "", false
		}
		lines := make([]Line, count)
		for line := range lines {
			lines[line] = c.snapshot.FileLine(file.index, line)
		}
		return lines, file.sourceDigest, true
	}
	count := c.reader.FileLineCount(file.index)
	if count < 0 {
		return nil, "", false
	}
	lines := make([]Line, count)
	ids := make(map[uint64]bool, len(lines))
	for line := range lines {
		lines[line] = c.reader.FileLine(file.index, line)
		id := lines[line].ID
		if id != 0 {
			if ids[id] {
				return nil, "", false
			}
			ids[id] = true
		}
	}
	_, headerDigest, incomplete, _ := readForSourceHeaders(len(lines), func(line int) Line { return lines[line] }, c.namePolicy)
	if incomplete || headerDigest != file.headerDigest {
		return nil, "", false
	}
	digest := declarationFileDigest(identity, lines)
	if file.sourceDigest != "" && file.sourceDigest != digest {
		return nil, "", false
	}
	file.sourceDigest = digest
	c.files[identity] = file
	return lines, digest, true
}

func (c *DeclarationCatalog) digestFileLocked(identity string) (string, bool) {
	file, ok := c.files[identity]
	if !ok || c.reader == nil {
		return "", false
	}
	if file.sourceDigest != "" {
		return file.sourceDigest, true
	}
	count := c.reader.FileLineCount(file.index)
	if count < 0 {
		return "", false
	}
	_, headerDigest, incomplete, _ := readForSourceHeaders(count, func(line int) Line {
		return c.reader.FileLine(file.index, line)
	}, c.namePolicy)
	if incomplete || headerDigest != file.headerDigest {
		return "", false
	}
	digest := digestForSourceReader(identity, count, func(line int) Line {
		return c.reader.FileLine(file.index, line)
	})
	file.sourceDigest = digest
	c.files[identity] = file
	return digest, true
}

func (c *DeclarationCatalog) Release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.reader = nil
	if c.sourceIndex != nil {
		c.sourceIndex.Release()
	}
	c.sourceIndex = nil
	c.snapshot = nil
	c.files = nil
	c.counts = nil
	c.blocked = nil
	c.constants = nil
	c.arrays = nil
	c.globals = nil
	c.globalCounts = nil
	c.shadow = FunctionShadowAuthority{}
	c.shadowReady = false
	c.shadowOK = false
	c.snapshotFiles = nil
	c.functionDefinitions = nil
	c.eventIndexes = nil
	c.mu.Unlock()
}

func (c *DeclarationCatalog) Digest() string {
	if c == nil {
		return ""
	}
	return c.digest
}

func (c *DeclarationCatalog) SourceRevision() string {
	if c == nil {
		return ""
	}
	return c.sourceDigest
}

func (c *DeclarationCatalog) SourceIndex() *Catalog {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sourceIndex
}

func (c *DeclarationCatalog) SourceDeclarations(kind DeclarationKind, scope, name string) []Declaration {
	if c == nil {
		return nil
	}
	var ok bool
	if scope != "" {
		scope, ok = c.namePolicy.NormalizeDefinition(pkpolicy.NameFunctions, scope)
		if !ok {
			return nil
		}
	}
	name, ok = c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	if !ok {
		return nil
	}
	c.mu.Lock()
	index := c.sourceIndex
	c.mu.Unlock()
	if index == nil {
		return nil
	}
	return index.Declarations(kind, scope, name)
}

func sourceCatalogReaderDigestLocked(catalog *DeclarationCatalog) string {
	if catalog == nil || catalog.reader == nil || len(catalog.files) == 0 {
		return ""
	}
	if catalog.snapshot != nil {
		if !catalog.snapshotUsableLocked() {
			return ""
		}
		return catalog.sourceDigest
	}
	count := catalog.reader.FileCount()
	if count != len(catalog.files) || count < 1 {
		return ""
	}
	identities := make([]string, count)
	digests := make([]string, count)
	for identity, file := range catalog.files {
		if file.index < 0 || file.index >= count || identities[file.index] != "" || catalog.reader.FileIdentity(file.index) != identity {
			return ""
		}
		lineCount := catalog.reader.FileLineCount(file.index)
		if lineCount < 0 {
			return ""
		}
		if reader, ok := catalog.reader.(guardedRegionReader); ok && reader.FileGuardRegionCount(file.index) != 0 {
			lines := make([]Line, lineCount)
			for line := range lineCount {
				lines[line] = catalog.reader.FileLine(file.index, line)
			}
			if !validateGuardRegions(catalog.reader, file.index, lines) {
				return ""
			}
		}
		identities[file.index] = identity
		digests[file.index] = digestForSourceReader(identity, lineCount, func(line int) Line {
			return catalog.reader.FileLine(file.index, line)
		})
	}
	for _, identity := range identities {
		if identity == "" {
			return ""
		}
	}
	return digestDeclarationCatalog(identities, digests, catalog.namePolicy.Revision(), strconv.Itoa(int(binarySaveMode(catalog.reader))), strconv.Itoa(int(spCharactersMode(catalog.reader))), strconv.FormatBool(functionNamesOpaque(catalog.reader)), builtinOverridesKey(catalog.reader))
}

func constIdentifier(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n,=():+-*/%!<>&|?#^~;\"'") {
		return false
	}
	switch key(name) {
	case "CONST", "REF", "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA":
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return first != 0 && first != utf8.RuneError && utf8.ValidString(name) && !unicode.IsDigit(first)
}

func parseConstDeclaration(source string, policies ...pkpolicy.NamePolicy) (string, int, bool) {
	if sourceSharpAmbiguous(source) {
		return "", 0, false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	command, rest := declarationCommand(strings.TrimSpace(source))
	if command != "#DIM" {
		return "", 0, false
	}
	var name string
	var value pkvalue.Value
	var ok bool
	if syntax.TopLevelEqual(rest) < 0 {
		name, ok = constName(rest, policy)
	} else {
		name, value, ok = singleConstValue(rest, false, policy)
	}
	if !ok || !constIdentifier(name) {
		return "", 0, false
	}
	return name, value.Min, true
}

func constName(head string, names pkpolicy.NamePolicy) (string, bool) {
	fields := strings.Fields(head)
	if len(fields) != 2 {
		return "", false
	}
	modifier, ok := names.Normalize(pkpolicy.NameVariables, fields[0])
	if !ok || modifier != "CONST" {
		return "", false
	}
	return names.Normalize(pkpolicy.NameVariables, fields[1])
}

func singleConstValue(rest string, stringArray bool, names pkpolicy.NamePolicy) (string, pkvalue.Value, bool) {
	head, initializer := splitTopLevelEqual(rest)
	parts := splitTopLevel(head, ',')
	name, ok := constName(parts[0], names)
	if !ok || initializer == "" {
		return "", pkvalue.Unknown(), false
	}
	_, value, ok := sourceDeclarationValues(parts[1:], initializer, stringArray, names, nil, true, nil)
	if !ok || !value.Tracked() {
		return "", pkvalue.Unknown(), false
	}
	return name, value, true
}

func summaryDeclarationName(source string, policies ...pkpolicy.NamePolicy) string {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	command, rest := declarationCommand(source)
	if command != "#DIM" && command != "#DIMS" {
		return ""
	}
	before, _, _ := strings.Cut(rest, ",")
	before, _, _ = strings.Cut(before, "=")
	fields := syntax.Fields(before, pkpolicy.DefaultSyntaxPolicy())
	if len(fields) == 0 {
		return ""
	}
	name := fields[len(fields)-1]
	if normalized, ok := policy.Normalize(pkpolicy.NameVariables, name); ok {
		return normalized
	}
	if !policy.Configured {
		return key(name)
	}
	return ""
}

func summarySourceIdentityLocation(identity string) (string, int, bool) {
	separator := strings.LastIndexByte(identity, ':')
	if separator <= 0 || separator == len(identity)-1 {
		return "", 0, false
	}
	line, err := strconv.Atoi(identity[separator+1:])
	if err != nil || line <= 0 {
		return "", 0, false
	}
	return identity[:separator], line, true
}
