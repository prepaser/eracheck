package ir

// Source and declaration metadata shared by the source IR and semantic
// stages. These records contain no evaluation or CFG state.
type Location struct {
	File         string `json:"-"`
	Line, Column int    `json:"-"`
}

type Function struct {
	Name                string              `json:"-"`
	At                  Location            `json:"-"`
	Labels              map[string]Location `json:"-"`
	Expression          bool                `json:"-"`
	StringReturn        bool                `json:"-"`
	ParamCount          int                 `json:"-"`
	ParamNames          []string            `json:"-"`
	ParamTargets        []string            `json:"-"`
	ParamTerms          []string            `json:"-"`
	ParamStrings        []bool              `json:"-"`
	ParamTypeKnown      []bool              `json:"-"`
	ParamBindingUnknown []bool              `json:"-"`
	ParamAssignable     []bool              `json:"-"`
	ParamRefs           []bool              `json:"-"`
	ParamOptional       []bool              `json:"-"`
	ParamPrivate        []bool              `json:"-"`
	ParamConst          []bool              `json:"-"`
	ParamDims           [][]int             `json:"-"`
	ParamDefaults       []string            `json:"-"`
	HasSignature        bool                `json:"-"`
	HasReturnF          bool                `json:"-"`
	Definite            bool                `json:"-"`
	Ambiguous           bool                `json:"-"`
	Duplicate           bool                `json:"-"`
}

type LocalDecl struct {
	Dims         []int `json:"-"`
	String       bool  `json:"-"`
	TypeKnown    bool  `json:"-"`
	Character    bool  `json:"-"`
	Ref          bool  `json:"-"`
	Constant     bool  `json:"-"`
	UnknownArray bool  `json:"-"`
}

type GlobalDecl struct {
	Decl       LocalDecl            `json:"-"`
	Count      int                  `json:"-"`
	Known      bool                 `json:"-"`
	SaveVar    bool                 `json:"-"`
	ConstValue int                  `json:"-"`
	ConstKnown bool                 `json:"-"`
	Evidence   []GlobalDeclEvidence `json:"-"`
}

type GlobalDeclEvidence struct {
	At     Location `json:"-"`
	Source string   `json:"-"`
}

type ValueRange struct {
	Min, Max int `json:"-"`
}

type RangeRefinement struct {
	Name   string     `json:"-"`
	Bounds ValueRange `json:"-"`
}
