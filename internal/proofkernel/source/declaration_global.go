package source

import (
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type forSourceGlobalDefinition struct {
	file            string
	line, index     int
	endLine         uint32
	id              uint64
	ownerLine       int
	ownerID         uint64
	ownerSourceLine uint32
	ownerEndLine    uint32
	ownerDigest     string
	name            string
	scope           string
	source          string
	digest          string
	ambiguous       bool
}

type GlobalDeclaration struct {
	Identity, Source, SHA256 string
	SourceAuthority          *GlobalDeclarationAuthority
}
type GlobalDeclarationAuthority struct {
	sourceAuthority DeclarationAuthority
	catalog         *DeclarationCatalog
	catalogDigest   string
	file            string
	line, index     int
	endLine         uint32
	id              uint64
	ownerLine       int
	ownerID         uint64
	ownerSourceLine uint32
	ownerEndLine    uint32
	ownerDigest     string
	name            string
	sourceDigest    string
	seal            string
}

type sourceDeclarationRegion struct {
	open      bool
	ambiguous bool
}

func (region *sourceDeclarationRegion) reset() {
	region.open, region.ambiguous = true, false
}

func (region *sourceDeclarationRegion) accepts(current Line, scope string, globalFile bool) bool {
	if !current.Active && !current.Ambiguous {
		return false
	}
	command, _ := declarationCommand(current.Text)
	if scope != "" && command != "" && !strings.HasPrefix(command, ";") && !strings.HasPrefix(command, "#") && !strings.HasPrefix(command, "[") {
		if current.Ambiguous || !current.Active || current.ConditionalDepth != 0 {
			region.ambiguous = true
		} else {
			region.open = false
		}
	}
	return current.Active && (scope != "" && region.open || scope == "" && globalFile)
}

func readForSourceGlobals(count int, lineAt func(int) Line, namePolicy policy.NamePolicy, globalFile bool) []forSourceGlobalDefinition {
	definitions := make([]forSourceGlobalDefinition, 0)
	scope := ""
	var region sourceDeclarationRegion
	ownerLine := -1
	var ownerID uint64
	var ownerSourceLine, ownerEndLine uint32
	ownerDigest := ""
	for index := range count {
		current := lineAt(index)
		if header, found := sourceHeaderDefinition(current, index, namePolicy); found {
			region.reset()
			ownerLine, ownerID, ownerSourceLine, ownerEndLine, ownerDigest = index, current.ID, current.Line, current.EndLine, TextDigest(current.Text)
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
		command, rest := declarationCommand(current.Text)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		name := summaryDeclarationName(current.Text, namePolicy)
		if name == "" || scope == "\x00ambiguous" {
			continue
		}
		before, _, _ := strings.Cut(rest, ",")
		before, _, _ = strings.Cut(before, "=")
		fields := strings.Fields(before)
		global := scope == ""
		for _, field := range fields {
			global = global || key(field) == "GLOBAL" || key(field) == "CHARADATA"
		}
		if !global {
			continue
		}
		definitions = append(definitions, forSourceGlobalDefinition{
			line: int(current.Line), index: index, endLine: current.EndLine, id: current.ID,
			ownerLine: ownerLine, ownerID: ownerID, ownerSourceLine: ownerSourceLine, ownerEndLine: ownerEndLine, ownerDigest: ownerDigest, name: name, scope: scope,
			source: current.Text, digest: TextDigest(current.Text), ambiguous: sourceSharpAmbiguous(current.Text) || region.ambiguous || current.Ambiguous || current.ConditionalDepth != 0,
		})
	}
	return definitions
}

func sourceGlobalAuthoritySeal(authority GlobalDeclarationAuthority) string {
	hash := newSummaryHash()
	writeSummaryHashString(hash, authority.catalogDigest)
	writeSummaryHashString(hash, authority.file)
	writeSummaryHashString(hash, strconv.Itoa(authority.line))
	writeSummaryHashString(hash, strconv.Itoa(authority.index))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.endLine), 10))
	writeSummaryHashString(hash, strconv.FormatUint(authority.id, 10))
	writeSummaryHashString(hash, strconv.Itoa(authority.ownerLine))
	writeSummaryHashString(hash, strconv.FormatUint(authority.ownerID, 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerSourceLine), 10))
	writeSummaryHashString(hash, strconv.FormatUint(uint64(authority.ownerEndLine), 10))
	writeSummaryHashString(hash, authority.ownerDigest)
	writeSummaryHashString(hash, authority.name)
	writeSummaryHashString(hash, authority.sourceDigest)
	return hex.EncodeToString(hash.Sum(nil))
}

func (c *DeclarationCatalog) IssueGlobalDeclaration(declaration GlobalDeclaration) (GlobalDeclarationAuthority, bool) {
	if c == nil || c.reader == nil || declaration.Identity == "" || declaration.Source == "" || declaration.SHA256 != TextDigest(declaration.Source) {
		return GlobalDeclarationAuthority{}, false
	}
	file, line, ok := summarySourceIdentityLocation(declaration.Identity)
	if !ok {
		return GlobalDeclarationAuthority{}, false
	}
	name := summaryDeclarationName(declaration.Source, c.namePolicy)
	if name == "" {
		return GlobalDeclarationAuthority{}, false
	}
	key := sourceGlobalDeclarationKey(file, line, name, declaration.Source)
	c.mu.Lock()
	definitions := c.globals[key]
	if len(definitions) != 1 || c.globalCounts[name] != 1 || definitions[0].ambiguous || c.reader == nil {
		c.mu.Unlock()
		return GlobalDeclarationAuthority{}, false
	}
	definition := definitions[0]
	var sourceAuthority DeclarationAuthority
	if c.sourceIndex != nil {
		indexed, sourceOK := c.sourceGlobalDeclaration(definition)
		if sourceOK {
			sourceAuthority, sourceOK = c.sourceIndex.IssueDeclaration(indexed)
		}
		if !sourceOK {
			c.mu.Unlock()
			return GlobalDeclarationAuthority{}, false
		}
	}
	authority := GlobalDeclarationAuthority{sourceAuthority: sourceAuthority, catalog: c, catalogDigest: c.digest, file: definition.file, line: definition.line, index: definition.index, endLine: definition.endLine, id: definition.id, ownerLine: definition.ownerLine, ownerID: definition.ownerID, ownerSourceLine: definition.ownerSourceLine, ownerEndLine: definition.ownerEndLine, ownerDigest: definition.ownerDigest, name: definition.name, sourceDigest: definition.digest}
	authority.seal = sourceGlobalAuthoritySeal(authority)
	c.mu.Unlock()
	return authority, true
}

func sourceGlobalDeclarationKey(file string, line int, name, source string) string {
	return file + "\x00" + strconv.Itoa(line) + "\x00" + name + "\x00" + TextDigest(source)
}

func (authority GlobalDeclarationAuthority) Valid(declaration GlobalDeclaration) bool {
	c := authority.catalog
	if c == nil || authority.seal == "" || authority.seal != sourceGlobalAuthoritySeal(authority) || authority.catalogDigest != c.digest || declaration.Identity == "" || declaration.Source == "" || declaration.SHA256 != TextDigest(declaration.Source) || declaration.Source != "" && TextDigest(declaration.Source) != authority.sourceDigest {
		return false
	}
	file, line, ok := summarySourceIdentityLocation(declaration.Identity)
	if !ok || file != authority.file || line != authority.line || summaryDeclarationName(declaration.Source, c.namePolicy) != authority.name {
		return false
	}
	c.mu.Lock()
	declarations := c.globals[sourceGlobalDeclarationKey(authority.file, authority.line, authority.name, declaration.Source)]
	if len(declarations) != 1 || c.globalCounts[authority.name] != 1 || declarations[0].ambiguous || c.reader == nil || binarySaveMode(c.reader) != c.binarySave {
		c.mu.Unlock()
		return false
	}
	definition := declarations[0]
	if c.sourceIndex != nil {
		indexed, ok := c.sourceGlobalDeclaration(definition)
		if !ok || !authority.sourceAuthority.Valid(indexed) {
			c.mu.Unlock()
			return false
		}
	}
	fileRecord, fileOK := c.files[authority.file]
	if !fileOK || c.reader.FileIdentity(fileRecord.index) != authority.file || definition.id != authority.id || definition.index != authority.index || definition.line != authority.line || definition.endLine != authority.endLine {
		c.mu.Unlock()
		return false
	}
	current := c.reader.FileLine(fileRecord.index, authority.index)
	if !current.Active || current.Ambiguous || current.ConditionalDepth != 0 || current.ID != authority.id || current.Line != uint32(authority.line) || current.EndLine != authority.endLine || TextDigest(current.Text) != authority.sourceDigest {
		c.mu.Unlock()
		return false
	}
	if authority.ownerLine >= 0 {
		header := c.reader.FileLine(fileRecord.index, authority.ownerLine)
		if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 || header.Line != authority.ownerSourceLine || header.EndLine != authority.ownerEndLine {
			c.mu.Unlock()
			return false
		}
		headerDefinition, found := sourceHeaderDefinition(header, authority.ownerLine, c.namePolicy)
		if !found || headerDefinition.id != authority.ownerID || headerDefinition.ambiguous || TextDigest(header.Text) != authority.ownerDigest {
			c.mu.Unlock()
			return false
		}
	}
	c.mu.Unlock()
	return true
}

func (c *DeclarationCatalog) sourceGlobalDeclaration(definition forSourceGlobalDefinition) (Declaration, bool) {
	for _, indexed := range c.sourceIndex.Declarations(DeclarationGlobal, definition.scope, definition.name) {
		if indexed.File == definition.file && indexed.Index == definition.index && indexed.Line == definition.line && indexed.EndLine == definition.endLine && indexed.ID == definition.id && indexed.Source == definition.source && indexed.Digest == definition.digest && indexed.Ambiguous == definition.ambiguous && indexed.OwnerLine == definition.ownerLine && indexed.OwnerID == definition.ownerID && indexed.OwnerSourceLine == definition.ownerSourceLine && indexed.OwnerEndLine == definition.ownerEndLine && indexed.OwnerDigest == definition.ownerDigest {
			return indexed, true
		}
	}
	return Declaration{}, false
}

func (authority *GlobalDeclarationAuthority) Catalog() *DeclarationCatalog {
	if authority == nil {
		return nil
	}
	return authority.catalog
}
func (authority *GlobalDeclarationAuthority) BelongsTo(c *DeclarationCatalog) bool {
	return authority != nil && c != nil && authority.catalog == c
}
func (authority *GlobalDeclarationAuthority) StructuralFingerprint() string {
	if authority == nil {
		return "source-authority:none"
	}
	h := newSummaryHash()
	writeSummaryHashString(h, authority.catalogDigest)
	c := authority.catalog
	if c == nil {
		writeSummaryHashString(h, "catalog:none")
	} else {
		c.mu.Lock()
		if c.reader == nil {
			writeSummaryHashString(h, "source-catalog:released")
		} else {
			writeSummaryHashString(h, "source-catalog:"+c.digest+":"+c.sourceDigest)
		}
		c.mu.Unlock()
	}
	writeSummaryHashString(h, authority.file)
	writeSummaryHashUint64(h, uint64(int64(authority.line)))
	writeSummaryHashUint64(h, uint64(int64(authority.index)))
	writeSummaryHashUint64(h, uint64(authority.endLine))
	writeSummaryHashUint64(h, authority.id)
	writeSummaryHashUint64(h, uint64(int64(authority.ownerLine)))
	writeSummaryHashUint64(h, authority.ownerID)
	writeSummaryHashUint64(h, uint64(authority.ownerSourceLine))
	writeSummaryHashUint64(h, uint64(authority.ownerEndLine))
	writeSummaryHashString(h, authority.ownerDigest)
	writeSummaryHashString(h, authority.name)
	writeSummaryHashString(h, authority.sourceDigest)
	writeSummaryHashString(h, authority.seal)
	return "source-authority:" + hex.EncodeToString(h.Sum(nil))
}

func (authority *GlobalDeclarationAuthority) Name() string {
	if authority == nil {
		return ""
	}
	return authority.name
}
