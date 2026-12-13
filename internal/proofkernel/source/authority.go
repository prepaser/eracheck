package source

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// HeaderAuthority is an opaque capability issued for one indexed source
// header. Its private catalog reference prevents callers from manufacturing a
// valid token by copying a digest.
type HeaderAuthority struct {
	catalog        *Catalog
	catalogDigest  string
	file           string
	filePosition   int
	headerPosition int
	index          int
	id             uint64
	digest         string
	seal           [32]byte
}

func (c *Catalog) IssueHeader(header Header) (HeaderAuthority, bool) {
	if c == nil || header.File == "" || header.Index < 0 {
		return HeaderAuthority{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return HeaderAuthority{}, false
	}
	file, ok := c.fileLocked(header.File)
	if !ok || header.Index >= len(file.Lines) {
		return HeaderAuthority{}, false
	}
	position, found := slices.BinarySearchFunc(file.Headers, header.Index, func(candidate Header, index int) int {
		return cmp.Compare(candidate.Index, index)
	})
	if !found || !sameHeader(file.Headers[position], header) {
		return HeaderAuthority{}, false
	}
	authority := HeaderAuthority{catalog: c, catalogDigest: c.digest, file: header.File, filePosition: file.Index,
		headerPosition: position, index: header.Index, id: header.ID, digest: file.HeaderDigest}
	authority.seal = sealHeaderAuthority(authority)
	return authority, true
}

func (a HeaderAuthority) Valid(header Header) bool {
	c := a.catalog
	if c == nil || a.seal != sealHeaderAuthority(a) || header.File != a.file || header.Index != a.index || header.ID != a.id {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released || c.digest != a.catalogDigest || a.filePosition < 0 || a.filePosition >= len(c.files) {
		return false
	}
	file := c.files[a.filePosition]
	return file.Identity == a.file && file.HeaderDigest == a.digest && a.headerPosition >= 0 && a.headerPosition < len(file.Headers) &&
		sameHeader(file.Headers[a.headerPosition], header)
}

type DeclarationAuthority struct {
	catalog       *Catalog
	catalogDigest string
	kind          DeclarationKind
	scope, name   string
	file          string
	index         int
	id            uint64
	digest        string
	seal          [32]byte
}

func (c *Catalog) IssueDeclaration(declaration Declaration) (DeclarationAuthority, bool) {
	if c == nil || declaration.File == "" || declaration.Name == "" || declaration.Index < 0 {
		return DeclarationAuthority{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released {
		return DeclarationAuthority{}, false
	}
	key := declarationKey{kind: declaration.Kind, scope: declaration.Scope, name: declaration.Name}
	items := c.declarations[key]
	if len(items) != 1 || !sameDeclaration(items[0], declaration) {
		return DeclarationAuthority{}, false
	}
	item := items[0]
	authority := DeclarationAuthority{catalog: c, catalogDigest: c.digest, kind: item.Kind, scope: item.Scope, name: item.Name, file: item.File, index: item.Index, id: item.ID, digest: item.Digest}
	authority.seal = sealDeclarationAuthority(authority)
	return authority, true
}

func (a DeclarationAuthority) Valid(declaration Declaration) bool {
	c := a.catalog
	if c == nil || a.seal != sealDeclarationAuthority(a) || declaration.Kind != a.kind || declaration.Scope != a.scope || declaration.Name != a.name || declaration.File != a.file || declaration.Index != a.index || declaration.ID != a.id {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.released || c.digest != a.catalogDigest {
		return false
	}
	items := c.declarations[declarationKey{kind: a.kind, scope: a.scope, name: a.name}]
	return len(items) == 1 && items[0].Digest == a.digest && sameDeclaration(items[0], declaration)
}

func sealHeaderAuthority(a HeaderAuthority) [32]byte {
	var buf [320]byte
	data := append(buf[:0], a.catalogDigest...)
	data = append(data, a.file...)
	data = binary.LittleEndian.AppendUint64(data, uint64(a.filePosition))
	data = binary.LittleEndian.AppendUint64(data, uint64(a.headerPosition))
	data = binary.LittleEndian.AppendUint64(data, uint64(a.index))
	data = binary.LittleEndian.AppendUint64(data, a.id)
	return sha256.Sum256(append(data, a.digest...))
}

func sealDeclarationAuthority(a DeclarationAuthority) [32]byte {
	var buf [320]byte
	data := append(buf[:0], a.catalogDigest...)
	data = binary.LittleEndian.AppendUint64(data, uint64(a.kind))
	data = append(data, a.scope...)
	data = append(data, a.name...)
	data = append(data, a.file...)
	data = binary.LittleEndian.AppendUint64(data, uint64(a.index))
	data = binary.LittleEndian.AppendUint64(data, a.id)
	return sha256.Sum256(append(data, a.digest...))
}

func (c *Catalog) fileLocked(identity string) (File, bool) {
	for _, file := range c.files {
		if file.Identity == identity {
			return file, true
		}
	}
	return File{}, false
}

func sameHeader(left, right Header) bool {
	if left.File != right.File || left.Index != right.Index || left.ID != right.ID || left.Line != right.Line || left.EndLine != right.EndLine || left.Text != right.Text || left.Name != right.Name || left.Ambiguous != right.Ambiguous || len(left.Possible) != len(right.Possible) {
		return false
	}
	for index := range left.Possible {
		if left.Possible[index] != right.Possible[index] {
			return false
		}
	}
	return true
}

func sameDeclaration(left, right Declaration) bool {
	if left.Kind != right.Kind || left.File != right.File || left.Index != right.Index || left.Line != right.Line || left.EndLine != right.EndLine || left.ID != right.ID || left.OwnerLine != right.OwnerLine || left.OwnerID != right.OwnerID || left.OwnerSourceLine != right.OwnerSourceLine || left.OwnerEndLine != right.OwnerEndLine || left.OwnerDigest != right.OwnerDigest || left.Scope != right.Scope || left.Name != right.Name || left.Source != right.Source || left.Digest != right.Digest || left.Ambiguous != right.Ambiguous || left.Value != right.Value || left.StringType != right.StringType || left.CharacterData != right.CharacterData || len(left.Dimensions) != len(right.Dimensions) {
		return false
	}
	for index := range left.Dimensions {
		if left.Dimensions[index] != right.Dimensions[index] {
			return false
		}
	}
	return true
}
