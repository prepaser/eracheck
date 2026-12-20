package ir

import (
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"sync"
)

type ParsedSourceLine struct {
	At      Location          `json:"-"`
	EndLine int               `json:"-"`
	ID      model.StatementID `json:"-"`
	St      SyntaxStatement   `json:"-"`
}

type OperandIR struct {
	raw           uint32
	text          model.TextRef
	Arena         *Arena       `json:"-"`
	Expression    model.ExprID `json:"-"`
	symbol        model.SymbolID
	Array         bool `json:"-"`
	Parsed        bool `json:"-"`
	subexpression bool
}

type ActualIR struct {
	Value     model.ActualOperand `json:"-"`
	Parsed    bool                `json:"-"`
	ArrayRank int                 `json:"-"`
}

type AssignmentIR struct {
	Target   OperandIR `json:"-"`
	Operator string    `json:"-"`
	Value    OperandIR `json:"-"`
}

type CaseClauseIR struct {
	Raw        string      `json:"-"`
	Operator   string      `json:"-"`
	Values     []OperandIR `json:"-"`
	Comparison bool        `json:"-"`
}

type Statement struct {
	Store *StatementStore     `json:"-"`
	Model *ModelStatementView `json:"-"`
	ID    uint32              `json:"-"`
}

const (
	EmptyStatementMask = uint32(1 << 31)
	cfgCommandShift    = 27
	cfgCommandMask     = uint32(7 << cfgCommandShift)
)

type StatementStore struct {
	arena     *Arena
	reader    model.IRReader
	Cores     []model.CompactStatement `json:"-"`
	Locations []model.SourceLocation   `json:"-"`
	DetailIDs []uint32                 `json:"-"`
	Details   []StatementDetail        `json:"-"`
	Extras    []statementExtra         `json:"-"`
	Operands  []OperandIR              `json:"-"`
}

type ModelStatementView struct {
	Arena                      *Arena         `json:"-"`
	Reader                     model.IRReader `json:"-"`
	Engine                     string         `json:"-"`
	metadataShadowed           map[string]bool
	definiteExpressionMethods  map[string]bool
	stringArraySourcesComplete bool
	stringArrayRangesValid     []bool
	staticCharacterCalls       *sync.Map
	staticPrivateNames         *sync.Map
	staticCandidates           *staticFunctionIndex
	Paths                      []string                                            `json:"-"`
	Sources                    []model.SourceFile                                  `json:"-"`
	SourceByPath               map[string]int                                      `json:"-"`
	FunctionRanges             map[modelFunctionSourceKey]modelFunctionSourceRange `json:"-"`
	RuntimeEffects             map[RuntimeEffectKey]model.RuntimeEffect            `json:"-"`
	GuardGroups                map[model.StatementID]uint32                        `json:"-"`
	NamePolicy                 pkpolicy.NamePolicy                                 `json:"-"`
}

type RuntimeEffectKey struct {
	Statement model.StatementID         `json:"-"`
	Site      uint32                    `json:"-"`
	Family    model.RuntimeEffectFamily `json:"-"`
}

type StatementDetail struct {
	expression  OperandIR
	OperandAt   uint32 `json:"-"`
	declaration model.DeclarationID
	ExtraID     uint32 `json:"-"`
	OperandN    uint32 `json:"-"`
	HasOperands bool   `json:"-"`
}

type statementExtra struct {
	assignment    AssignmentIR
	increment     OperandIR
	callNames     []string
	caseClauses   []CaseClauseIR
	hasAssignment bool
	incrementBy   int8
}

type FunctionIR struct {
	Name             string   `json:"-"`
	At               Location `json:"-"`
	Declaration, End int      `json:"-"`
}

type Source struct {
	Path              string                `json:"-"`
	Encoding          SourceEncoding        `json:"-"`
	NamePolicy        pkpolicy.NamePolicy   `json:"-"`
	SyntaxPolicy      pkpolicy.SyntaxPolicy `json:"-"`
	Model             *ModelStatementView   `json:"-"`
	store             *StatementStore
	Flow              model.FlowFile `json:"-"`
	testLines         []uint32
	testFunctions     []FunctionIR
	localDeclarations *localDeclarationIndex
}

type StatementCachePolicy struct {
	assignment bool
	increment  bool
	expression bool
	caseClause bool
}

type OperandSpan struct {
	Start  uint32 `json:"-"`
	Count  uint32 `json:"-"`
	Cached bool   `json:"-"`
}

type OperandView struct {
	Arena  *Arena             `json:"-"`
	Reader model.IRReader     `json:"-"`
	Span   model.OperandRange `json:"-"`
	values []OperandIR
}
