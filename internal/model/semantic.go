package model

type CallReference struct {
	At               Location
	Operands         OperandRange
	Owner            string
	Op               string
	Target           string
	ArgumentCount    int
	ParameterCount   int
	Optional         bool
	OwnerResolved    bool
	TargetDefined    bool
	TargetDefinite   bool
	TargetAmbiguous  bool
	TargetExpression bool
	HasSignature     bool
	Arguments        []Argument
}

type ExpressionReference struct {
	At                   Location
	Statement            StatementID
	Site                 uint32
	Operands             OperandRange
	Owner                string
	Target               string
	Arguments            []Argument
	Certain              bool
	Flow                 bool
	CycleFlow            bool
	FlowCertain          bool
	BuiltinFallback      bool
	CallText             TextRef
	Excluded             bool
	DeferredFormatted    bool
	DeferredConstruction bool
	BlockedByParent      bool
}

type FormReference struct {
	At        Location
	Owner     string
	Prefix    string
	Operation FormOperation
}

type EventCallReference struct {
	At     Location
	Owner  string
	Target string
}

type JumpReference struct {
	At        Location
	Function  string
	Target    string
	Known     bool
	Ambiguous bool
	Optional  bool
}

// Only stores that need a different view from the frontend's expression operands are recorded.
type AssignmentBindings struct {
	ByDetail map[StatementDetailID]AssignmentBinding
}

type AssignmentBinding struct {
	Statement StatementID
	Mode      AssignmentMode
}

type SemanticResult struct {
	Assignments            *AssignmentBindings
	InvalidFunctionHeaders map[Location]bool
	ConditionalGlobals     map[string]bool
	ConditionalLocals      map[string]map[string]bool
	Functions              []FunctionSymbol
	Variables              []VariableSymbol
	Globals                []GlobalSymbol
	Declarations           []DeclarationStatus
	Labels                 []LabelSymbol
	Calls                  []CallReference
	DynamicCallArguments   map[StatementID][]Argument
	Expressions            []ExpressionReference
	Forms                  []FormReference
	EventCalls             []EventCallReference
	Jumps                  []JumpReference
	RuntimeEffects         []RuntimeEffect
	RuntimeChecks          []RuntimeDiagnostic
	// BoundERDNameTables is the declaration-bound ERD copy for flow.
	BoundERDNameTables NameTables
	Candidates         []DiagnosticCandidate
}

func (b *AssignmentBindings) Bind(reader IRReader, id StatementID, mode AssignmentMode) {
	if b.ByDetail == nil {
		b.ByDetail = make(map[StatementDetailID]AssignmentBinding)
	}
	b.ByDetail[reader.StatementRef(id).Detail] = AssignmentBinding{Statement: id, Mode: mode}
}

type ArgumentGuard uint8

const (
	ArgumentGuardNone ArgumentGuard = iota
	ArgumentGuardRGB
	ArgumentGuardRGBValue
	ArgumentGuardNumeric
	ArgumentGuardArrayRange
	ArgumentGuardArrayExtrema
	ArgumentGuardArrayStart
	ArgumentGuardOperands
	ArgumentGuardBarLength
	ArgumentGuardMask
	ArgumentGuardArraySelector
	ArgumentGuardArrayDynamicRange
	ArgumentGuardArrayCommand
	ArgumentGuardArrayCopyName
	ArgumentGuardBitCommand
	ArgumentGuardXMLGetSelector
	ArgumentGuardDataTableType
	ArgumentGuardNumericValue
	ArgumentGuardXMLInlineDocument
	ArgumentGuardXMLDocumentPayload
	ArgumentGuardXMLMutation
	ArgumentGuardXMLInsertion
	ArgumentGuardXMLSetNode
	ArgumentGuardXMLGetXPath
	ArgumentGuardCharacterSlot
)

type GuardOperands struct {
	Count int
	Mask  uint64
	Index int
}

type RuntimeDiagnostic struct {
	Statement             StatementID
	Site                  uint32
	Candidate             DiagnosticCandidate
	PreconditionBuiltin   string
	PreconditionSatisfied bool
	DeferredFormatted     bool
	ArgumentGuard         ArgumentGuard
	GuardBuiltin          string
	GuardOperands         GuardOperands
	ArrayLimit            int
	ArrayCommandDynamic   bool
	ArrayString           bool
	ArrayCharacter        bool
	DataTableColumnType   bool
	OnConstruction        bool
	ConstructionOperand   TextRef
	Suppressed            bool
	Unreachable           bool
	ParseFailed           bool
	ConstructionFailed    bool
}

type RuntimeEffectStatus uint8

const (
	RuntimeEffectUnknown RuntimeEffectStatus = iota
	RuntimeEffectCertified
	RuntimeEffectRejected
)

type RuntimeEffectFamily uint8

const (
	RuntimeEffectVariable RuntimeEffectFamily = iota + 1
	RuntimeEffectCharacter
	RuntimeEffectNamedVariable
)

// RuntimeEffectOperation identifies the source construct that claimed an
// effect. It lets the flow stage ask the proof kernel to authenticate only the
// constructs it understands without treating a semantic status as evidence.
type RuntimeEffectOperation uint8

const (
	RuntimeEffectOperationUnknown RuntimeEffectOperation = iota
	RuntimeEffectDirectAssignment
	RuntimeEffectNamedSetVar
	RuntimeEffectNamedVarSetEx
	RuntimeEffectDefaultCharacter
)

type RuntimeEffect struct {
	Statement       StatementID
	Site            uint32
	Family          RuntimeEffectFamily
	Operation       RuntimeEffectOperation
	Status          RuntimeEffectStatus
	Target          ActualOperand
	TargetString    bool
	TargetTypeKnown bool
	TargetCertified bool
	ValueTypeKnown  bool
	ValueString     bool
	CharacterDelta  uint8
}

type DeclarationStatus struct {
	Statement StatementID
	Valid     bool
	Variable  int32
}

type FunctionSymbol struct {
	Name         string
	At           Location
	File         FileID
	Range        StatementRange
	Header       FunctionHeader
	Modifiers    EventModifiers
	Expression   bool
	StringReturn bool
	HasReturnF   bool
	Definite     bool
	Ambiguous    bool
	Duplicate    bool
}

type LabelSymbol struct {
	Name      string
	Function  string
	Body      StatementID
	At        Location
	Duplicate bool
}

type VariableScope uint8

const (
	VariableGlobal VariableScope = iota
	VariableLocal
	VariableParameter
)

type VariableSymbol struct {
	Statement    StatementID
	Name         string
	Function     string
	At           Location
	Evidence     []DeclarationEvidence
	Scope        VariableScope
	Dimensions   []int
	String       bool
	Character    bool
	TypeKnown    bool
	Ref          bool
	Constant     bool
	Private      bool
	UnknownArray bool
	ConstValue   int
	ConstKnown   bool
	Count        int
}

type DeclarationEvidence struct {
	At     Location
	Source string
}

type GlobalSymbol struct {
	Name         string
	Dimensions   []int
	String       bool
	Character    bool
	Constant     bool
	UnknownArray bool
	Known        bool
	SaveData     bool
	ConstValue   int
	ConstKnown   bool
	Count        int
	Evidence     []DeclarationEvidence
}

type DeclarationModifier uint16

const (
	DeclarationConst DeclarationModifier = 1 << iota
	DeclarationRef
	DeclarationDynamic
	DeclarationStatic
	DeclarationGlobal
	DeclarationSaveData
	DeclarationCharaData
)

type DeclarationSyntax struct {
	Command           string
	Name              string
	Size              string
	DimensionSource   string
	InitializerSource string
	DimensionCount    int
	InitializerCount  int
	Modifiers         DeclarationModifier
	RepeatedModifiers DeclarationModifier
	HasInitializer    bool
	UnexpectedSource  bool
	Recognized        bool
	Ambiguous         bool
}

func (d DeclarationSyntax) Has(modifier DeclarationModifier) bool {
	return d.Modifiers&modifier != 0
}

func (d DeclarationSyntax) EachDimension(visit func(string) bool) {
	eachDeclarationPart(d.DimensionSource, d.DimensionCount, visit)
}

func (d DeclarationSyntax) EachInitializer(visit func(string) bool) {
	eachDeclarationPart(d.InitializerSource, d.InitializerCount, visit)
}

func (d DeclarationSyntax) Dimension(index int) string {
	return declarationPart(d.DimensionSource, d.DimensionCount, index)
}

func (d DeclarationSyntax) Initializer(index int) string {
	return declarationPart(d.InitializerSource, d.InitializerCount, index)
}

func declarationPart(source string, count, want int) string {
	value := ""
	eachDeclarationPart(source, count, func(current string) bool {
		if want == 0 {
			value = current
			return false
		}
		want--
		return true
	})
	return value
}

func eachDeclarationPart(source string, count int, visit func(string) bool) {
	if count <= 0 || visit == nil {
		return
	}
	start, emitted, proceed := 0, 0, true
	visitDeclarationCommas(source, func(at int) {
		if !proceed {
			return
		}
		proceed = visit(source[start:at])
		emitted++
		start = at + 1
	})
	if proceed && emitted < count {
		visit(source[start:])
	}
}

type DeclarationEvaluator interface {
	Integer(string) (int, bool)
	StringType(string) (bool, bool)
}

type ValueDeclaration struct {
	Dimensions   []int
	String       bool
	Character    bool
	Ref          bool
	Constant     bool
	UnknownArray bool
}

type FunctionSignature struct {
	Names          []string
	Dimensions     [][]int
	Strings        []bool
	TypeKnown      []bool
	Refs           []bool
	Optional       []bool
	BindingUnknown []bool
}

type FunctionParameter struct {
	Name             string
	Term             string
	Indexed          bool
	Default          string
	Optional         bool
	Assignable       bool
	Constant         bool
	Ref              bool
	Private          bool
	BindingUnknown   bool
	String           bool
	Character        bool
	TypeKnown        bool
	DefaultString    bool
	DefaultTypeKnown bool
	Dimensions       []int
	UnknownArray     bool
}

type FunctionHeader struct {
	Parameters   []FunctionParameter
	Subnames     []string
	HasSignature bool
	Error        string
}

type FunctionContext struct {
	Name       string
	Expression bool
}

type EventModifiers struct {
	Single   bool
	Later    bool
	Priority bool
	Only     bool
}

type Argument struct {
	Source           string
	Actual           ActualOperand
	Parsed           bool
	Local            bool
	Declared         bool
	ValueKnown       bool
	ValueString      bool
	FormattedDynamic bool
	Integer          int
	IntegerKnown     bool
	Declaration      ValueDeclaration
}

type RefParameter struct {
	Dimensions []int
	String     bool
	TypeKnown  bool
}

type MutationArgument struct {
	Actual   ActualOperand
	Shadowed bool
}

// Each statement has at most one FORM target. Its arguments bind in the caller's scope.
func (r *SemanticResult) BindDynamicArguments(id StatementID, args []Argument) {
	if r.DynamicCallArguments == nil {
		r.DynamicCallArguments = make(map[StatementID][]Argument)
	}
	r.DynamicCallArguments[id] = args
}
