// Package source owns immutable source snapshots and their structural indexes.
//
// The package deliberately knows nothing about the proofkernel verifier. It
// parses source headers and declarations from a reader using the supplied
// runtime name policy, then owns copies of the input lines and never exposes
// mutable backing storage.
package source

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"sync"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Line struct {
	ID                uint64
	Line, EndLine     uint32
	ConditionalDepth  uint32
	ConditionalOnly   bool // The line's presence is uncertain, but its syntax and expansion are known.
	DeclarationFree   bool
	Text              string
	Active, Ambiguous bool
	GuardRole         GuardRole
	GuardDebug        bool
	GuardGroup        uint32
}

type Reader interface {
	FileCount() int
	FileIdentity(file int) string
	FileLineCount(file int) int
	FileLine(file, line int) Line
}

type Header struct {
	File      string
	Index     int
	ID        uint64
	Line      uint32
	EndLine   uint32
	Text      string
	Name      string
	Possible  []string
	Ambiguous bool
}

type headerParser interface {
	Header(line Line, index int) (Header, bool)
	RequiresID(line Line) bool
}

type DeclarationKind uint8

const (
	DeclarationConst DeclarationKind = iota + 1
	DeclarationArray
	DeclarationGlobal
)

type Declaration struct {
	Kind                          DeclarationKind
	File                          string
	Index, Line                   int
	EndLine                       uint32
	ID                            uint64
	OwnerLine                     int
	OwnerID                       uint64
	OwnerSourceLine, OwnerEndLine uint32
	OwnerDigest                   string
	Scope, Name, Source, Digest   string
	Ambiguous                     bool
	Value                         pkvalue.Value
	Dimensions                    []int
	StringType, CharacterData     bool
}

type File struct {
	Identity     string
	Index        int
	Lines        []Line
	Headers      []Header
	Declarations []Declaration
	HeaderDigest string
	SourceDigest string
}

type Catalog struct {
	mu             sync.RWMutex
	policyRevision string
	digest         string
	sourceDigest   string
	files          []File
	headers        map[string][]Header
	declarations   map[declarationKey][]Declaration
	incomplete     bool
	released       bool
}

type declarationKey struct {
	kind  DeclarationKind
	scope string
	name  string
}

// Compile copies every file from reader before indexing it. Parsing is owned
// by this package; callers provide source lines and the runtime name policy
// only. A malformed reader rejects compilation entirely.
func Compile(reader Reader, namePolicy pkpolicy.NamePolicy) *Catalog {
	policyRevision := namePolicy.Revision()
	policy := namePolicy.Effective()
	return compile(reader, policyRevision, sourceParser{policy: policy}, func(file File) []Declaration {
		return sourceDeclarationsWithPolicy(file, policy)
	})
}

func compile(reader Reader, policyRevision string, parser headerParser, declarations func(File) []Declaration) *Catalog {
	if reader == nil || reader.FileCount() == 0 || parser == nil {
		return nil
	}
	binarySave, spCharacters, opaque := binarySaveMode(reader), spCharactersMode(reader), functionNamesOpaque(reader)
	catalog := &Catalog{
		policyRevision: policyRevision,
		files:          make([]File, reader.FileCount()),
		headers:        map[string][]Header{},
		declarations:   map[declarationKey][]Declaration{},
	}
	identities := make([]string, len(catalog.files))
	headerDigests := make([]string, len(catalog.files))
	sourceDigests := make([]string, len(catalog.files))
	for index := range catalog.files {
		identity := reader.FileIdentity(index)
		count := reader.FileLineCount(index)
		if identity == "" || count < 0 {
			return nil
		}
		lines := make([]Line, count)
		ids := make(map[uint64]struct{}, count)
		for line := range lines {
			current := reader.FileLine(index, line)
			if current.ID != 0 {
				if _, duplicate := ids[current.ID]; duplicate {
					return nil
				}
				ids[current.ID] = struct{}{}
			} else if current.Active && parser.RequiresID(current) {
				return nil
			}
			lines[line] = cloneLine(current)
		}
		if !validateGuardRegions(reader, index, lines) {
			return nil
		}
		file := File{Identity: identity, Index: index, Lines: lines}
		for line, current := range lines {
			header, found := parser.Header(current, line)
			if !found {
				continue
			}
			header = cloneHeader(header)
			header.File, header.Index = identity, line
			file.Headers = append(file.Headers, header)
			if header.Name != "" {
				catalog.headers[header.Name] = append(catalog.headers[header.Name], header)
			}
			for _, name := range header.Possible {
				catalog.headers[name] = append(catalog.headers[name], header)
			}
			if header.Name == "" && len(header.Possible) == 0 {
				catalog.incomplete = true
			}
		}
		if declarations != nil {
			for _, declaration := range declarations(file) {
				declaration = cloneDeclaration(declaration)
				declaration.File = identity
				file.Declarations = append(file.Declarations, declaration)
				key := declarationKey{kind: declaration.Kind, scope: declaration.Scope, name: declaration.Name}
				catalog.declarations[key] = append(catalog.declarations[key], declaration)
			}
		}
		file.HeaderDigest = digestHeaders(file.Headers)
		file.SourceDigest = digestLines(identity, lines)
		catalog.files[index] = file
		identities[index], headerDigests[index], sourceDigests[index] = identity, file.HeaderDigest, file.SourceDigest
	}
	if binarySaveMode(reader) != binarySave || spCharactersMode(reader) != spCharacters || functionNamesOpaque(reader) != opaque {
		return nil
	}
	context := []string{policyRevision, strconv.Itoa(int(binarySave)), strconv.Itoa(int(spCharacters)), strconv.FormatBool(opaque)}
	catalog.digest = digestCatalog(identities, headerDigests, context...)
	catalog.sourceDigest = digestCatalog(identities, sourceDigests, context...)
	return catalog
}

func (c *Catalog) Digest() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return ""
	}
	return c.digest
}

func (c *Catalog) SourceDigest() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return ""
	}
	return c.sourceDigest
}

func (c *Catalog) PolicyRevision() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return ""
	}
	return c.policyRevision
}

func (c *Catalog) Incomplete() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.released && c.incomplete
}

func (c *Catalog) FileCount() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return 0
	}
	return len(c.files)
}

func (c *Catalog) FileIdentity(index int) string {
	file, ok := c.fileView(index)
	if !ok {
		return ""
	}
	return file.Identity
}

func (c *Catalog) FileLineCount(index int) int {
	file, ok := c.fileView(index)
	if !ok {
		return -1
	}
	return len(file.Lines)
}

func (c *Catalog) FileLine(index, line int) Line {
	file, ok := c.fileView(index)
	if !ok || line < 0 || line >= len(file.Lines) {
		return Line{}
	}
	return file.Lines[line]
}

func (c *Catalog) File(identity string) (File, bool) {
	if c == nil {
		return File{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return File{}, false
	}
	for _, file := range c.files {
		if file.Identity == identity {
			return cloneFile(file), true
		}
	}
	return File{}, false
}

func (c *Catalog) Headers(name string) []Header {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return nil
	}
	result := make([]Header, len(c.headers[name]))
	for index, header := range c.headers[name] {
		result[index] = cloneHeader(header)
	}
	return result
}

func (c *Catalog) Declarations(kind DeclarationKind, scope, name string) []Declaration {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return nil
	}
	items := c.declarations[declarationKey{kind: kind, scope: scope, name: name}]
	result := make([]Declaration, len(items))
	for index, item := range items {
		result[index] = cloneDeclaration(item)
	}
	return result
}

// Release invalidates all accessors. It is intended for the owner of a
// project analysis; authority values retain no caller-controlled backing data.
func (c *Catalog) Release() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.released = true
	c.files = nil
	c.headers = nil
	c.declarations = nil
	c.digest, c.sourceDigest = "", ""
}

func (c *Catalog) fileView(index int) (File, bool) {
	if c == nil {
		return File{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released || index < 0 || index >= len(c.files) {
		return File{}, false
	}
	return c.files[index], true
}

func cloneLine(line Line) Line { return line }

func cloneHeader(header Header) Header {
	header.Possible = append([]string(nil), header.Possible...)
	return header
}

func cloneDeclaration(declaration Declaration) Declaration {
	declaration.Dimensions = append([]int(nil), declaration.Dimensions...)
	return declaration
}

func cloneFile(file File) File {
	file.Lines = append([]Line(nil), file.Lines...)
	headers := file.Headers
	file.Headers = make([]Header, len(headers))
	for index, header := range headers {
		file.Headers[index] = cloneHeader(header)
	}
	declarations := file.Declarations
	file.Declarations = make([]Declaration, len(declarations))
	for index, declaration := range declarations {
		file.Declarations[index] = cloneDeclaration(declaration)
	}
	return file
}

type fieldHash struct {
	h [32]byte
	b []byte
}

func newFieldHash() *fieldHash { return &fieldHash{} }

func (h *fieldHash) String(value string) {
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(len(value)))
	h.b = append(h.b, length[:]...)
	h.b = append(h.b, value...)
}

func (h *fieldHash) Uint(value uint64) { h.String(strconv.FormatUint(value, 10)) }

func (h *fieldHash) Digest() string {
	h.h = sha256.Sum256(h.b)
	return hex.EncodeToString(h.h[:])
}

func digestHeaders(headers []Header) string {
	h := newFieldHash()
	for _, header := range headers {
		h.String(itoa(header.Index))
		h.Uint(header.ID)
		h.String(header.Name)
		for _, name := range header.Possible {
			h.String(name)
		}
		h.String(header.Text)
		h.String(boolString(header.Ambiguous))
	}
	return h.Digest()
}

func digestLines(identity string, lines []Line) string {
	h := newFieldHash()
	h.String(identity)
	for _, line := range lines {
		h.Uint(line.ID)
		h.Uint(uint64(line.Line))
		h.Uint(uint64(line.EndLine))
		h.String(line.Text)
		h.String(boolString(line.Active))
		h.String(boolString(line.Ambiguous))
		h.Uint(uint64(line.ConditionalDepth))
		h.String(boolString(line.ConditionalOnly))
		h.String(boolString(line.DeclarationFree))
		if line.GuardRole != GuardNone {
			h.String("guard")
			h.Uint(uint64(line.GuardRole))
			h.String(boolString(line.GuardDebug))
			h.Uint(uint64(line.GuardGroup))
		}
	}
	return h.Digest()
}

func digestCatalog(identities, digests []string, context ...string) string {
	h := newFieldHash()
	for _, value := range context {
		h.String(value)
	}
	h.String(itoa(len(identities)))
	for index := range identities {
		h.String(identities[index])
		h.String(digests[index])
	}
	return h.Digest()
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		index--
		digits[index] = '-'
	}
	return string(digits[index:])
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
