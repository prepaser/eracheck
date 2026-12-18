package model

import (
	"path/filepath"
	"slices"
	"strings"
)

// TriState represents a runtime configuration value that may be unavailable.
type TriState uint8

const (
	TriUnknown TriState = iota
	TriEnabled
	TriDisabled
)

func (v TriState) Known() bool { return v == TriEnabled || v == TriDisabled }

// TemplateIDs is a sorted immutable character-template ID set.
type TemplateIDs []int64

func (ids TemplateIDs) Contains(id int64) bool {
	_, found := slices.BinarySearch(ids, id)
	return found
}

// CharacterTemplateFacts records the conservative intersection (Definite) and
// union (Possible) of the two supported character-CSV interpretations.
type CharacterTemplateFacts struct {
	DefiniteAll    TemplateIDs
	PossibleAll    TemplateIDs
	DefiniteNormal TemplateIDs
	PossibleNormal TemplateIDs
	DefiniteSP     TemplateIDs
	PossibleSP     TemplateIDs
	Complete       bool
}

// CharacterCatalogEvidence retains each discovered template source once so an
// independent verifier can rebuild the catalog without consulting frontend
// parser state. Conditional sources participate in Possible facts only.
type CharacterCatalogEvidence struct {
	Sources              []CharacterTemplateEvidence
	Complete             bool
	CFLAGAliases         []CharacterAliasEvidence
	CFLAGAliasesKnown    bool
	CFLAGAliasesComplete bool
	// IgnoreCaseKnown distinguishes a loaded runtime policy from legacy
	// callers that construct catalog evidence without policy metadata.
	IgnoreCase           TriState
	IgnoreCaseKnown      bool
	SystemAllowFullSpace TriState
}

type CharacterAliasEvidence struct {
	Identity string
	Source   string
	SHA256   string
}

type CharacterTemplateEvidence struct {
	Identity    string
	Source      string
	SHA256      string
	Conditional bool
}

// GameBaseDefaultCharacterEvidence retains the selected GameBase source for
// independently authenticating ADDDEFCHARA's fixed character-count delta.
// An empty value deliberately carries no runtime fact.
type GameBaseDefaultCharacterEvidence struct {
	Identity     string
	Source       string
	SHA256       string
	Engine       string
	FullSpace    TriState
	Replacement  string
	ContextKnown bool
}

type LoaderFacts struct {
	Runtime RuntimeSettings
	// SourceOrderAmbiguous means loader-time source order cannot be mapped to
	// the selected runtime's enumeration or collation semantics.
	SourceOrderAmbiguous    bool
	RepeatedSources         map[string]int
	Debug                   bool
	RenameTable             RenameTable
	CSVNameTables           NameTables
	ERDNameTables           NameTables
	Lazy                    LazyManifest
	AutoConvertArguments    bool
	AllowOmittedArguments   bool
	VariableSizes           map[string][]int
	VariableSizeFacts       VariableSizeFacts
	Aliases                 map[string]map[string]int
	UserTableSources        []UserTableSource
	UserTableSourcesUnknown bool
	SPCharacters            TriState
	SearchSubdirectories    TriState
	CharacterTemplates      CharacterTemplateFacts
	CharacterCatalog        CharacterCatalogEvidence
	GameBaseDefaultChara    GameBaseDefaultCharacterEvidence
}

type UserTableSource struct {
	Key              NameTableKey
	Table            NameTable
	PrimaryPath      string
	PrimaryError     *DiagnosticCandidate
	PrimaryUnknown   bool
	PrimaryExcluded  bool
	CompanionPath    string
	CompanionEvents  []UserTableAliasEvent
	CompanionUnknown bool
	ERD              bool
}

type UserTableAliasEvent struct {
	At    Location
	Name  string
	Index int
	Issue *DiagnosticCandidate
}

type VariableSizeFacts struct {
	Ambiguous map[string]bool // Conflicting loader evidence, excluding missing sizes in partial projects.
	Bounds    map[string][]int
	Forbidden map[string]bool
	Unknown   map[string]bool
}

type LazyManifest struct {
	Providers                 map[string]LazyProvider
	Roots                     []string
	Problems                  []LazyProblem
	FunctionMatch             NameMatch
	FunctionMatchKnown        bool
	FunctionOrdinalIgnoreCase bool
	FunctionCommonFold        bool
	FunctionCultureSensitive  bool
}

type LazyProvider struct {
	Path string
	At   Location
}

type LazyProblem struct {
	At      Location
	Message string
}

func (m LazyManifest) Resolve(name, first, second string) (string, bool) {
	key, ok := m.functionName(name)
	if !ok {
		return "", false
	}
	provider, ok := m.Providers[key]
	if !ok {
		return "", false
	}
	first, second = NormalizeLazyPath("", first), NormalizeLazyPath("", second)
	return provider.Path, (provider.Path == first || provider.Path == second) &&
		WithinLazyRoot(first, m.Roots) && WithinLazyRoot(second, m.Roots)
}

func (m LazyManifest) functionName(name string) (string, bool) {
	match := m.FunctionMatch
	if !m.FunctionMatchKnown {
		match = NameMatchFold
	}
	name = TrimSyntaxSpace(name, DefaultSyntaxPolicy())
	if m.FunctionCultureSensitive && LegacyFoldAmbiguous(name) {
		return "", false
	}
	switch match {
	case NameMatchFold:
		if m.FunctionOrdinalIgnoreCase {
			return OrdinalIgnoreCaseFold(name), true
		}
		if m.FunctionCommonFold && CommonFoldAmbiguous(name) {
			return "", false
		}
		return strings.ToUpper(name), true
	case NameMatchExact:
		return name, true
	default:
		return "", false
	}
}

func NormalizeLazyPath(root, path string) string {
	path = strings.ReplaceAll(strings.TrimSpace(path), `\`, string(filepath.Separator))
	if root == "" && path != "" && !filepath.IsAbs(path) {
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
	}
	return OrdinalIgnoreCaseFold(filepath.Clean(filepath.Join(root, path)))
}

func WithinLazyRoot(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
