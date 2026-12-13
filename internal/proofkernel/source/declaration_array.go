package source

import (
	"encoding/hex"
	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type forSourceArrayDefinition struct {
	file                        string
	line                        int
	index                       int
	id                          uint64
	endLine                     uint32
	scope, name, source, digest string
	ownerLine                   int
	ownerID                     uint64
	ownerDigest                 string
	ownerStart, ownerEnd        uint32
	dimensions                  []int
	stringType, characterData   bool
	ambiguous                   bool
}

// ArrayDeclarationAuthority binds an array witness to a declaration in
// the source catalog. It is intentionally opaque; callers cannot manufacture
// authority by copying a declaration digest.
type ArrayDeclarationAuthority struct {
	sourceAuthority      DeclarationAuthority
	catalog              *DeclarationCatalog
	catalogDigest        string
	file                 string
	line                 int
	index                int
	id                   uint64
	endLine              uint32
	scope                string
	name                 string
	sourceDigest         string
	ownerLine            int
	ownerID              uint64
	ownerDigest          string
	ownerStart, ownerEnd uint32
	seal                 string
}

func (authority ArrayDeclarationAuthority) Location() (string, int) {
	return authority.file, authority.line
}

func readForSourceArrays(count int, lineAt func(int) Line, policy pkpolicy.NamePolicy, globalFile bool, evidenceByScope ...map[string][]ConstDeclarationEvidence) []forSourceArrayDefinition {
	definitions := make([]forSourceArrayDefinition, 0)
	scope := ""
	var region sourceDeclarationRegion
	ownerLine := -1
	var ownerID uint64
	ownerDigest := ""
	var ownerStart, ownerEnd uint32
	for line := range count {
		current := lineAt(line)
		if header, found := sourceHeaderDefinition(current, line, policy); found {
			region.reset()
			ownerLine, ownerID, ownerDigest = line, current.ID, TextDigest(current.Text)
			ownerStart, ownerEnd = current.Line, current.EndLine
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
		text := strings.TrimSpace(current.Text)
		if text == "" || text[0] != '#' {
			continue
		}
		sharpAmbiguous := sourceSharpAmbiguous(current.Text)
		command, rest := sourceCommand(current.Text)
		name, dimensions, stringType, ok := sourceArrayDeclarationWithEvidenceType(current.Text, nil, policy)
		if sharpAmbiguous && (command == "#LOCALSIZE" || command == "#LOCALSSIZE") {
			name, dimensions, stringType, ok = sourceLocalSizeDeclaration(command, rest)
		}
		if !ok && !sharpAmbiguous && len(evidenceByScope) != 0 {
			name, dimensions, stringType, ok = sourceArrayDeclarationWithEvidenceType(current.Text, sourceArrayDimensionEvidence(scope, evidenceByScope[0], policy), policy)
		}
		if declared := summaryDeclarationName(current.Text, policy); declared != "" {
			name = declared
		}
		name, nameOK := policy.Normalize(pkpolicy.NameVariables, name)
		if !nameOK || name == "" {
			continue
		}
		ambiguous := sharpAmbiguous || !ok || len(dimensions) == 0 || scope == "\x00ambiguous" || region.ambiguous || current.Ambiguous || current.ConditionalDepth != 0
		definition := forSourceArrayDefinition{
			line: int(current.Line), index: line, id: current.ID, endLine: current.EndLine, scope: scope, name: name, source: current.Text,
			digest: TextDigest(current.Text), dimensions: append([]int(nil), dimensions...),
			ownerLine: ownerLine, ownerID: ownerID, ownerDigest: ownerDigest,
			ownerStart: ownerStart, ownerEnd: ownerEnd,
			stringType: stringType, characterData: sourceDeclarationIsCharacterData(current.Text), ambiguous: ambiguous,
		}
		definitions = append(definitions, definition)
		if sharpAmbiguous && command == "#LOCALSIZE" {
			definition.name, _ = policy.Normalize(pkpolicy.NameVariables, "LOCALS")
			definition.stringType = true
			definitions = append(definitions, definition)
		}
	}
	return definitions
}

func sourceArrayDimensionEvidence(scope string, evidenceByScope map[string][]ConstDeclarationEvidence, policies ...pkpolicy.NamePolicy) []ConstDeclarationEvidence {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	evidence := append([]ConstDeclarationEvidence(nil), evidenceByScope[scope]...)
	if scope == "" {
		return evidence
	}
	local := make(map[string]bool, len(evidence))
	for _, item := range evidence {
		name, ok := policy.Normalize(pkpolicy.NameVariables, item.Name)
		if ok {
			local[name] = true
		}
	}
	for _, item := range evidenceByScope[""] {
		name, ok := policy.Normalize(pkpolicy.NameVariables, item.Name)
		if ok && !local[name] {
			evidence = append(evidence, item)
		}
	}
	return evidence
}

func sourceDeclarationIsCharacterData(source string) bool {
	_, rest := declarationCommand(strings.TrimSpace(source))
	head, _, _ := strings.Cut(rest, ",")
	head, _, _ = strings.Cut(head, "=")
	fields := strings.Fields(head)
	for _, modifier := range fields[:max(len(fields)-1, 0)] {
		if key(modifier) == "CHARADATA" {
			return true
		}
	}
	return false
}

func arrayWitnessDimensions(witness ArrayDeclarationWitness) []int {
	if len(witness.Dimensions) != 0 {
		return witness.Dimensions
	}
	if witness.Dimension == 1 && witness.Size > 0 {
		return []int{witness.Size}
	}
	return nil
}

func sourceArrayAuthoritySeal(authority ArrayDeclarationAuthority) string {
	hash := newSummaryHash()
	writeSummaryHashString(hash, authority.catalogDigest)
	writeSummaryHashString(hash, authority.file)
	writeSummaryHashString(hash, strconv.Itoa(authority.line))
	writeSummaryHashString(hash, strconv.Itoa(authority.index))
	writeSummaryHashString(hash, strconv.FormatUint(authority.id, 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.endLine), 10))
	writeSummaryHashString(hash, authority.scope)
	writeSummaryHashString(hash, authority.name)
	writeSummaryHashString(hash, authority.sourceDigest)
	writeSummaryHashString(hash, strconv.Itoa(authority.ownerLine))
	writeSummaryHashString(hash, strconv.FormatUint(authority.ownerID, 10))
	writeSummaryHashString(hash, authority.ownerDigest)
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerStart), 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerEnd), 10))
	return hex.EncodeToString(hash.Sum(nil))
}

func (c *DeclarationCatalog) IssueArrayDeclaration(scope string, witness ArrayDeclarationWitness) (ArrayDeclarationAuthority, bool) {
	if c == nil || c.reader == nil || witness.File == "" || witness.Name == "" || witness.Source == "" {
		return ArrayDeclarationAuthority{}, false
	}
	if scope != "" {
		var ok bool
		scope, ok = c.namePolicy.Normalize(pkpolicy.NameFunctions, scope)
		if !ok {
			return ArrayDeclarationAuthority{}, false
		}
	}
	name, ok := c.namePolicy.Normalize(pkpolicy.NameVariables, witness.Name)
	if !ok || name == "" {
		return ArrayDeclarationAuthority{}, false
	}
	c.mu.Lock()
	definitions := c.arrays[forSourceConstKey(scope, name)]
	witnessDimensions := arrayWitnessDimensions(witness)
	matches := make([]forSourceArrayDefinition, 0, 1)
	for _, definition := range definitions {
		if definition.file == witness.File && definition.digest == TextDigest(witness.Source) && definition.source == witness.Source {
			matches = append(matches, definition)
		}
	}
	if len(definitions) != 1 || len(matches) != 1 || matches[0].ambiguous || !sameArrayIntSlice(matches[0].dimensions, witnessDimensions) || matches[0].stringType != witness.String || matches[0].characterData != witness.CharacterData {
		c.mu.Unlock()
		return ArrayDeclarationAuthority{}, false
	}
	definition := matches[0]
	var sourceAuthority DeclarationAuthority
	if c.sourceIndex != nil {
		var sourceOK bool
		sourceAuthority, sourceOK = c.sourceIndex.IssueDeclaration(sourceArrayDeclaration(definition))
		if !sourceOK {
			c.mu.Unlock()
			return ArrayDeclarationAuthority{}, false
		}
	}
	authority := ArrayDeclarationAuthority{sourceAuthority: sourceAuthority, catalog: c, catalogDigest: c.digest, file: definition.file, line: definition.line, index: definition.index, id: definition.id, endLine: definition.endLine, scope: definition.scope, name: definition.name, sourceDigest: definition.digest, ownerLine: definition.ownerLine, ownerID: definition.ownerID, ownerDigest: definition.ownerDigest, ownerStart: definition.ownerStart, ownerEnd: definition.ownerEnd}
	authority.seal = sourceArrayAuthoritySeal(authority)
	c.mu.Unlock()
	return authority, true
}

func (authority ArrayDeclarationAuthority) valid(scope string, witness ArrayDeclarationWitness) bool {
	c := authority.catalog
	if c == nil || authority.seal == "" || authority.seal != sourceArrayAuthoritySeal(authority) || authority.catalogDigest != c.digest {
		return false
	}
	if scope != "" {
		var ok bool
		scope, ok = c.namePolicy.Normalize(pkpolicy.NameFunctions, scope)
		if !ok {
			return false
		}
	}
	name, ok := c.namePolicy.Normalize(pkpolicy.NameVariables, witness.Name)
	dimensions := arrayWitnessDimensions(witness)
	if !ok || authority.scope != scope || authority.name != name || witness.File != authority.file || witness.Line != authority.line || witness.Source == "" ||
		witness.Dimension != len(dimensions) || len(dimensions) == 0 || witness.Size != dimensions[0] ||
		TextDigest(witness.Source) != authority.sourceDigest {
		return false
	}
	c.mu.Lock()
	definitions := c.arrays[forSourceConstKey(authority.scope, authority.name)]
	if len(definitions) != 1 || definitions[0].ambiguous || c.reader == nil || binarySaveMode(c.reader) != c.binarySave {
		c.mu.Unlock()
		return false
	}
	definition := definitions[0]
	if c.sourceIndex != nil && !authority.sourceAuthority.Valid(sourceArrayDeclaration(definition)) {
		c.mu.Unlock()
		return false
	}
	file, fileOK := c.files[authority.file]
	if !fileOK || definition.file != authority.file || definition.line != authority.line || definition.id != authority.id || c.reader.FileIdentity(file.index) != authority.file {
		c.mu.Unlock()
		return false
	}
	current := c.reader.FileLine(file.index, authority.index)
	if !current.Active || current.Ambiguous || current.ConditionalDepth != 0 || current.ID != authority.id || int(current.Line) != authority.line || current.EndLine != authority.endLine || TextDigest(current.Text) != authority.sourceDigest {
		c.mu.Unlock()
		return false
	}
	if authority.ownerLine >= 0 {
		header := c.reader.FileLine(file.index, authority.ownerLine)
		if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 || header.Line != authority.ownerStart || header.EndLine != authority.ownerEnd {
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
	if !c.authenticatesArrayDimensionEvidence(authority.scope, witness.DimensionEvidence) {
		return false
	}
	name, declaredDimensions, stringType, parsed := sourceArrayDeclarationWithEvidenceType(current.Text, witness.DimensionEvidence, c.namePolicy)
	if declared := summaryDeclarationName(current.Text, c.namePolicy); declared != "" {
		name = declared
	}
	name, nameOK := c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	return parsed && nameOK && name == authority.name && stringType == witness.String && sourceDeclarationIsCharacterData(current.Text) == witness.CharacterData && sameArrayIntSlice(declaredDimensions, dimensions)
}

func (c *DeclarationCatalog) authenticatesArrayDimensionEvidence(owner string, evidence []ConstDeclarationEvidence) bool {
	for _, item := range evidence {
		name, known := c.namePolicy.Normalize(pkpolicy.NameVariables, item.Name)
		if !known {
			return false
		}
		constantOwner := owner
		c.mu.Lock()
		local := len(c.arrays[forSourceConstKey(owner, name)]) != 0
		c.mu.Unlock()
		if !local {
			constantOwner = ""
		}
		authority, ok := c.IssueConstDeclaration(constantOwner, item.Name, value.Constant(item.Value))
		if !ok || authority.sourceDigest != item.SHA256 || TextDigest(item.Source) != authority.sourceDigest ||
			!authority.valid(c, authority.scope, item.Name, value.Constant(item.Value)) {
			return false
		}
		c.mu.Lock()
		file, found := c.files[authority.file]
		if !found || c.reader == nil {
			c.mu.Unlock()
			return false
		}
		line := c.reader.FileLine(file.index, authority.line)
		c.mu.Unlock()
		if item.Identity != authority.file+":"+strconv.Itoa(int(line.Line)) {
			return false
		}
	}
	return true
}

func sameArrayIntSlice(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (authority ArrayDeclarationAuthority) validConsumer(owner string, witness ArrayDeclarationWitness) bool {
	if !authority.Valid(witness) {
		return false
	}
	catalog := authority.catalog
	if owner != "" {
		var ok bool
		owner, ok = catalog.namePolicy.Normalize(pkpolicy.NameFunctions, owner)
		if !ok {
			return false
		}
	}
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	if owner != "" {
		if catalog.reader == nil || catalog.incomplete || catalog.counts[owner] != 1 || catalog.blocked[owner] {
			return false
		}
		identity, definition, ok := catalog.uniqueDefinitionLocked(owner)
		file, found := catalog.files[identity]
		if !ok || !found || catalog.reader.FileIdentity(file.index) != identity {
			return false
		}
		header := catalog.reader.FileLine(file.index, definition.line)
		if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 || header.ID != definition.id || header.Text != definition.text {
			return false
		}
		if authority.scope != "" {
			return owner == authority.scope
		}
		return len(catalog.arrays[forSourceConstKey(owner, authority.name)]) == 0
	}
	if authority.scope != "" {
		return false
	}
	for _, declarations := range catalog.arrays {
		for _, declaration := range declarations {
			if declaration.scope != "" && declaration.name == authority.name {
				return false
			}
		}
	}
	return true
}

func (authority ArrayDeclarationAuthority) Valid(witness ArrayDeclarationWitness) bool {
	return authority.valid(authority.scope, witness)
}
func (authority ArrayDeclarationAuthority) ValidConsumer(owner string, witness ArrayDeclarationWitness) bool {
	return authority.validConsumer(owner, witness)
}
func (authority ArrayDeclarationAuthority) Owner() string                { return authority.scope }
func (authority ArrayDeclarationAuthority) Catalog() *DeclarationCatalog { return authority.catalog }

func (c *DeclarationCatalog) ArrayForConsumer(owner string, witness ArrayDeclarationWitness) bool {
	if c == nil {
		return false
	}
	name, known := c.namePolicy.Normalize(pkpolicy.NameVariables, witness.Name)
	if !known {
		return false
	}
	c.mu.Lock()
	declarations := c.arrays[forSourceConstKey(owner, name)]
	if len(declarations) == 0 {
		owner = ""
		declarations = c.arrays[forSourceConstKey(owner, name)]
	}
	if len(declarations) != 1 || binarySaveMode(c.reader) != c.binarySave || c.binarySave != 2 && sourceNeedsBinarySave(witness.Source, len(arrayWitnessDimensions(witness))) || declarations[0].file != witness.File || declarations[0].line != witness.Line || declarations[0].source != witness.Source || declarations[0].digest != witness.Digest || c.reader == nil {
		c.mu.Unlock()
		return false
	}
	declaration := declarations[0]
	file := c.files[declaration.file]
	if c.reader.FileIdentity(file.index) != declaration.file {
		c.mu.Unlock()
		return false
	}
	line := c.reader.FileLine(file.index, declaration.index)
	if declaration.ownerLine >= 0 {
		header := c.reader.FileLine(file.index, declaration.ownerLine)
		if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 || header.ID != declaration.ownerID || header.Line != declaration.ownerStart || header.EndLine != declaration.ownerEnd || TextDigest(header.Text) != declaration.ownerDigest {
			c.mu.Unlock()
			return false
		}
	}
	c.mu.Unlock()
	if !line.Active || line.Ambiguous || line.ConditionalDepth != 0 || line.ID != declaration.id || int(line.Line) != declaration.line || line.EndLine != declaration.endLine || TextDigest(line.Text) != witness.Digest {
		return false
	}
	return c.authenticatesArrayDimensionEvidence(owner, witness.DimensionEvidence)
}

func sourceArrayDeclaration(definition forSourceArrayDefinition) Declaration {
	return Declaration{Kind: DeclarationArray, File: definition.file, Index: definition.index, Line: definition.line, EndLine: definition.endLine, ID: definition.id, OwnerLine: definition.ownerLine, OwnerID: definition.ownerID, OwnerSourceLine: definition.ownerStart, OwnerEndLine: definition.ownerEnd, OwnerDigest: definition.ownerDigest, Scope: definition.scope, Name: definition.name, Source: definition.source, Digest: definition.digest, Ambiguous: definition.ambiguous, Dimensions: append([]int(nil), definition.dimensions...), StringType: definition.stringType, CharacterData: definition.characterData}
}

type ConstDeclarationEvidence struct {
	Identity string
	Source   string
	SHA256   string
	Name     string
	Value    int
}

type ArrayDeclarationWitness struct {
	Source, File, Name, Digest string
	Line, Dimension, Size      int
	String                     bool
	CharacterData              bool
	Dimensions                 []int
	DimensionSources           []string
	DimensionEvidence          []ConstDeclarationEvidence
	SourceAuthority            *ArrayDeclarationAuthority
}
