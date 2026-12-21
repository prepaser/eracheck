package model

import (
	"slices"
	"sort"
)

// WithAssignments selects the typed assignment view without changing the shared frontend store.
func (p Project) WithAssignments(bindings *AssignmentBindings) Project {
	if bindings == nil || len(p.sources) == 0 || p.sources[0].IR.assignments == bindings {
		return p
	}
	p.sources = slices.Clone(p.sources)
	for i := range p.sources {
		p.sources[i].IR.assignments = bindings
	}
	return p
}

// AssignmentMode reports whether a semantic view is attached. Unlisted assignments use expression mode.
func (r IRReader) AssignmentMode(id StatementDetailID) (AssignmentMode, bool) {
	if r.assignments == nil {
		return AssignmentExpression, false
	}
	return r.assignments.ByDetail[id].Mode, true
}

type SourceFile struct {
	ID                  FileID
	Path                string
	Text                string
	Encoding            string
	PossibleEncodings   []string
	RuntimeSettingSites int
	PreprocessingSites  int
	// DecodingAmbiguous means common runtime decoding could change source semantics.
	DecodingAmbiguous      bool
	DecodingUncertainLines map[uint32]bool
	DecodingFunctionNames  map[uint32][]string
	// SourceSetAmbiguous means source content or presence differs across possible runtime loads; its parsed facts are uncertain.
	SourceSetAmbiguous bool
	// LoaderEffectsOpaque means an unobserved alternative can contain arbitrary loader-time effects.
	LoaderEffectsOpaque bool
	Lines               []SourceLine
	Functions           []FunctionRange
	IR                  IRReader
	Targets             map[string]map[string]bool
	GuardRegions        []GuardRegion
}

// FunctionIndex searches ordered, non-overlapping statement ranges. Gaps return -1.
func (f SourceFile) FunctionIndex(id StatementID) int {
	i := sort.Search(len(f.Functions), func(i int) bool { return f.Functions[i].Statements.End > id })
	if i == len(f.Functions) || id < f.Functions[i].Statements.Start {
		return -1
	}
	return i
}

func (f SourceFile) FunctionAtHeader(id StatementID) (FunctionRange, bool) {
	i := f.FunctionIndex(id)
	if i < 0 || f.Functions[i].Header != id {
		return FunctionRange{}, false
	}
	return f.Functions[i], true
}

type GuardRegion struct {
	First uint32
	Debug bool
	Rows  []GuardRow
}

type GuardRow struct {
	Line, OpenLine, Arm uint32
	Text                string
	Active              bool
}

type GuardRole uint8

const (
	GuardNone GuardRole = iota
	GuardAnchor
	GuardOptional
	GuardDefinite
	GuardInactive
	GuardOmit
)

type SourceLine struct {
	Line                  uint32
	EndLine               uint32
	Statement             StatementID
	ConditionalDepth      uint32
	CFGCommand            CFGCommand
	SIFBreak              bool
	Analyze               bool
	Ambiguous             bool
	FunctionNameAmbiguous bool
	FunctionScopeCertain  bool
	DeclarationFree       bool
	GuardRole             GuardRole
	TextRef               TextRef
	GuardGroup            uint32
}

type SourceGuard struct {
	OpenLine uint32
	Arm      uint32
	State    TriState
}

type LogicalLine struct {
	Text    string
	Line    uint32
	EndLine uint32
	TextRef TextRef
}

type CFGCommand uint8

const (
	CFGNone CFGCommand = iota
	CFGPPIf
	CFGPPElseIf
	CFGPPElse
	CFGPPFinal
	CFGGuardAnchor
	CFGGuardOptional
)

func (c CFGCommand) String() string {
	switch c {
	case CFGPPIf:
		return "PPIF"
	case CFGPPElseIf:
		return "PPELSEIF"
	case CFGPPElse:
		return "PPELSE"
	case CFGPPFinal:
		return "PPENDIF"
	case CFGGuardAnchor:
		return "PPGUARD"
	default:
		return ""
	}
}

func (f SourceFile) StatementAt(id StatementID) Statement {
	record, ok := f.IR.Statement(id)
	if !ok {
		return Statement{}
	}
	value := func(id SymbolID) string { return f.IR.Symbol(id) }
	target := value(record.Target)
	tokenCount := record.TokenCount
	if record.Flags&StatementMutationTargetFlag != 0 {
		target = ""
	}
	text := f.IR.Text(record.Text)
	operands := ""
	end := uint64(record.OperandStart) + uint64(record.OperandLen)
	if record.OperandLen > 0 && end <= uint64(len(text)) {
		operands = text[record.OperandStart:uint32(end)]
	}
	return Statement{
		Kind: record.Kind, Text: text, Command: value(record.Command), Operands: operands,
		OperandStart: record.OperandStart,
		Name:         value(record.Name), Target: target, First: value(record.First),
		FirstKind: record.FirstKind, TokenCount: tokenCount,
	}
}

type Project struct {
	files              []string
	sources            []SourceFile
	sourcesComplete    bool
	sourceSetAmbiguous bool
	macros             map[string]string
	loader             LoaderFacts
}

func NewProject(files []string, sources []SourceFile) Project {
	return Project{
		files:           append([]string(nil), files...),
		sources:         append([]SourceFile(nil), sources...),
		sourcesComplete: true,
	}
}

func (p Project) WithSourcesComplete(complete bool) Project {
	p.sourcesComplete = complete
	return p
}

func (p Project) SourcesComplete() bool { return p.sourcesComplete }

func (p Project) WithSourceSetAmbiguous(ambiguous bool) Project {
	p.sourceSetAmbiguous = ambiguous
	return p
}

func (p Project) SourceSetAmbiguous() bool { return p.sourceSetAmbiguous }

func (p Project) WithFrontend(sources []SourceFile, macros map[string]string) Project {
	p.sources = sources
	p.macros = macros
	return p
}

func (p Project) WithLoaderFacts(facts LoaderFacts) Project {
	p.loader = facts
	return p
}

func (p Project) FileCount() int { return len(p.files) }

func (p Project) Files() []string { return append([]string(nil), p.files...) }

// Sources copies the outer slice; nested stores are borrowed and read-only.
func (p Project) Sources() []SourceFile { return append([]SourceFile(nil), p.sources...) }

// SourceView returns a borrowed stage view without duplicating retained IR.
// Callers must not mutate the returned slice or its source files.
func (p Project) SourceView() []SourceFile { return p.sources }

// MacroView returns the borrowed macro environment for the current stage.
// Callers must not mutate the returned map.
func (p Project) MacroView() map[string]string { return p.macros }

// LoaderFacts returns borrowed, read-only loader metadata.
func (p Project) LoaderFacts() LoaderFacts { return p.loader }
