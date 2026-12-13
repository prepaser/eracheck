package call

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

type Call struct {
	Target, Fn      string             `json:"-"`
	Alternatives    []string           `json:"-"`
	Op              string             `json:"-"`
	Optional        bool               `json:"-"`
	TargetDefined   bool               `json:"-"`
	TargetDefinite  bool               `json:"-"`
	TargetAmbiguous bool               `json:"-"`
	Source          bool               `json:"-"`
	FormSeed        *FormTargetSeed    `json:"-"`
	Args            []string           `json:"-"`
	Actuals         []flowir.ActualIR  `json:"-"`
	ArgStrings      []bool             `json:"-"`
	ArgKnown        []bool             `json:"-"`
	ArgDecls        []flowir.LocalDecl `json:"-"`
	ArgLocal        []bool             `json:"-"`
	At              flowir.Location    `json:"-"`
}

type FormTargetSeed struct {
	Statement model.StatementID            `json:"-"`
	TargetID  model.FormTargetID           `json:"-"`
	Operation model.FormOperation          `json:"-"`
	Proof     *application.FormTargetProof `json:"-"`
}

type CallEventRef struct {
	Fn string          `json:"-"`
	At flowir.Location `json:"-"`
}

type ExprRef struct {
	Target, Fn           string             `json:"-"`
	Statement            model.StatementID  `json:"-"`
	Site                 uint32             `json:"-"`
	Args                 []string           `json:"-"`
	Actuals              []flowir.ActualIR  `json:"-"`
	ArgStrings, ArgKnown []bool             `json:"-"`
	ArgValues            []int              `json:"-"`
	ArgValueKnown        []bool             `json:"-"`
	ArgDecls             []flowir.LocalDecl `json:"-"`
	ArgLocal             []bool             `json:"-"`
	Certain              bool               `json:"-"`
	Source               bool               `json:"-"`
	BuiltinFallback      bool               `json:"-"`
	At                   flowir.Location    `json:"-"`
}

type FormRef struct {
	Prefix string          `json:"-"`
	Fn     string          `json:"-"`
	At     flowir.Location `json:"-"`
}
