package model

type TextRef struct {
	Store  uint32
	Offset uint32
	Length uint32
}

const ownedTextMask = uint32(1 << 31)

func SourceTextRef(file FileID, offset, length uint32) TextRef {
	if file == 0 || uint32(file)&ownedTextMask != 0 || length == 0 {
		return TextRef{}
	}
	return TextRef{Store: uint32(file), Offset: offset, Length: length}
}

func OwnedTextRef(id OwnedTextID, length uint32) TextRef {
	if id == 0 || uint32(id)&ownedTextMask != 0 || length == 0 {
		return TextRef{}
	}
	return TextRef{Store: ownedTextMask | uint32(id), Length: length}
}

func (r TextRef) Owned() bool { return r.Store&ownedTextMask != 0 }
func (r TextRef) File() FileID {
	if r.Owned() {
		return 0
	}
	return FileID(r.Store)
}

func (r TextRef) Slice(offset, length uint32) TextRef {
	if uint64(offset)+uint64(length) > uint64(r.Length) || uint64(r.Offset)+uint64(offset) > 1<<32-1 || length == 0 {
		return TextRef{}
	}
	r.Offset += offset
	r.Length = length
	return r
}

type StatementDetail struct {
	OpaqueOperands bool
	Declaration    DeclarationID
	Function       FunctionHeaderID
	Expression     OperandID
	Operands       OperandRange
	Assignment     AssignmentID
	Increment      OperandID
	IncrementBy    int8
	AssignmentMode AssignmentMode
	Cases          CaseClauseRange
	Calls          ExpressionCallRange
	CallArguments  OperandRange
	Evaluated      OperandRange
	Construction   OperandRange
	DoubleEqual    OperandID
	Indexes        IndexUseRange
	FormTarget     FormTargetID
}

type OperandFlags uint8

const (
	OperandParsed OperandFlags = 1 << iota
	OperandArray
	OperandStringField
)

type OperandRecord struct {
	Text  TextRef
	Expr  ExprID
	Flags OperandFlags
}

func (o OperandRecord) Parsed() bool { return o.Flags&OperandParsed != 0 }
func (o OperandRecord) Array() bool  { return o.Flags&OperandArray != 0 }

type OperandRange struct {
	Start OperandID
	Count uint32
}

type AssignmentMode uint8

const (
	AssignmentExpression AssignmentMode = iota
	AssignmentText
	AssignmentUncertain
)

type AssignmentRecord struct {
	Target, Value OperandID
	RawDetail     StatementDetailID
	Operator      SymbolID
}

type CaseClauseRecord struct {
	Text       TextRef
	Operator   SymbolID
	Values     OperandRange
	Comparison bool
}

type CaseClauseRange struct {
	Start CaseClauseID
	Count uint32
}

type ExpressionCallRecord struct {
	Target       SymbolID
	Arguments    OperandRange
	Text         TextRef
	Excluded     bool
	KnownSkipped bool
}

type ExpressionCallRange struct {
	Start ExpressionCallID
	Count uint32
}

type IndexUseFlags uint8

const (
	IndexUseComplete IndexUseFlags = 1 << iota
	IndexUseCharacter
)

type IndexUseRecord struct {
	Expression ExprID
	Offset     uint16
	Length     uint8
	Flags      IndexUseFlags
}

func (i IndexUseRecord) Complete() bool  { return i.Flags&IndexUseComplete != 0 }
func (i IndexUseRecord) Character() bool { return i.Flags&IndexUseCharacter != 0 }

type IndexUseRange struct {
	Start IndexUseID
	Count uint32
}

type FormOperation uint8

const (
	FormOperationNone FormOperation = iota
	FormOperationCall
	FormOperationCallF
	FormOperationJump
	FormOperationGoto
)

type FormBranch uint8

const (
	FormAlways FormBranch = iota
	FormCondition
	FormThen
	FormElse
)

type FormPartRecord struct {
	Text       TextRef
	Expression OperandID
	Numeric    bool
	Branch     FormBranch
}

func (p FormPartRecord) Dynamic() bool { return p.Expression != 0 }

type FormPartRange struct {
	Start FormPartID
	Count uint32
}

type FormTargetRecord struct {
	Parts        FormPartRange
	Arguments    OperandRange
	Operation    FormOperation
	Optional     bool
	HasArguments bool
	HasSubname   bool
	Structured   bool
	Complete     bool
	Ambiguous    bool
}

type ActualKind uint8

const (
	ActualUnknown ActualKind = iota
	ActualName
	ActualElement
	ActualWholeArray
	ActualInvalid
)

type ActualOperand struct {
	Kind   ActualKind
	Name   string
	Suffix string
	Exact  bool
}

type BlockKind uint8

const (
	BlockNone BlockKind = iota
	BlockIf
	BlockSelect
	BlockFor
	BlockRepeat
	BlockWhile
	BlockDo
	BlockTryList
	BlockCatch
	BlockData
	BlockDataList
	BlockNoSkip
)

type BlockAnnotation struct {
	Kind        BlockKind
	Depth       uint16
	Pair        StatementID
	Role        BlockRole
	Recovered   bool
	Fallthrough bool
}

type BlockRole uint8

const (
	BlockRoleNone BlockRole = iota
	BlockRoleOpen
	BlockRoleBranch
	BlockRoleClose
)

type StatementRecord struct {
	Kind                     StatementKind
	Location                 SourceLocation
	Text                     TextRef
	Command, Name, Target    SymbolID
	First                    SymbolID
	FirstKind                TokenKind
	TokenCount               uint16
	OperandStart, OperandLen uint32
	Detail                   StatementDetailID
	Block                    BlockAnnotation
	Flags                    StatementFlags
}

type StatementFlags uint8

const (
	StatementCallsParsed StatementFlags = 1 << iota
	StatementEvaluatedParsed
	StatementFlowInvalid
	StatementIndexesParsed
	StatementUncertainOperands
	StatementMutationTargetFlag
	StatementSyntaxInvalid
	StatementConditionalPresence
)

type CompactStatement struct {
	Text                     string
	OperandStart, OperandLen uint32
	Command, Name, Target    SymbolID
	First                    SymbolID
	Kind                     StatementKind
	FirstKind                TokenKind
	TokenCount               uint16
}

type StatementRange struct {
	Start, End StatementID
}

type FunctionRange struct {
	Name               SymbolID
	Header             StatementID
	Statements         StatementRange
	StructureUncertain bool
	FlowUncertain      bool
}

// FlowLine packs the flow projection into the same width as StatementID.
type FlowLine uint32

const (
	flowLineStatementBits = 27
	flowLineStatementMask = 1<<flowLineStatementBits - 1
	flowLineCFGShift      = flowLineStatementBits
	flowLineEmpty         = 1 << 31
)

func NewFlowLine(statement StatementID, command CFGCommand) FlowLine {
	if uint32(statement) > flowLineStatementMask || uint32(command) > 7 {
		panic("flow line value exceeds packed representation")
	}
	return FlowLine(uint32(statement) | uint32(command)<<flowLineCFGShift)
}

func (l FlowLine) Statement() StatementID {
	return StatementID(uint32(l) & flowLineStatementMask)
}

func (l FlowLine) CFGCommand() CFGCommand {
	return CFGCommand(uint32(l) >> flowLineCFGShift & 7)
}

func (l FlowLine) Empty() bool { return uint32(l)&flowLineEmpty != 0 }

func (l FlowLine) WithEmpty() FlowLine { return l | flowLineEmpty }

// FlowFunctionRange indexes a FlowFile rather than the project statement
// arena. Header remains the source statement identity for location lookup.
type FlowFunctionRange struct {
	Name             SymbolID
	Header           StatementID
	Declaration, End uint32
}

// FlowFile owns the retained flow projection for one source file. Callers
// transfer ownership of lines to avoid retaining a second statement-ID slice.
type FlowFile struct {
	lines     []FlowLine
	functions []FlowFunctionRange
}

func NewFlowFile(source SourceFile, lines []FlowLine) FlowFile {
	headers := make(map[StatementID]FunctionRange, len(source.Functions))
	for _, function := range source.Functions {
		headers[function.Header] = function
	}
	functions := make([]FlowFunctionRange, 0, len(source.Functions))
	for index, line := range lines {
		if line.Empty() {
			continue
		}
		function, ok := headers[line.Statement()]
		if !ok {
			continue
		}
		if len(functions) > 0 {
			functions[len(functions)-1].End = uint32(index)
		}
		functions = append(functions, FlowFunctionRange{
			Name: function.Name, Header: function.Header,
			Declaration: uint32(index), End: uint32(len(lines)),
		})
	}
	return FlowFile{lines: lines, functions: functions}
}

func (f FlowFile) LineCount() int { return len(f.lines) }

func (f FlowFile) Line(index int) (FlowLine, bool) {
	if index < 0 || index >= len(f.lines) {
		return 0, false
	}
	return f.lines[index], true
}

func (f FlowFile) FunctionCount() int { return len(f.functions) }

func (f FlowFile) Function(index int) (FlowFunctionRange, bool) {
	if index < 0 || index >= len(f.functions) {
		return FlowFunctionRange{}, false
	}
	return f.functions[index], true
}
