package ir

import "github.com/prepaser/eracheck/internal/model"

type ExprID = model.ExprID
type SymbolID = model.SymbolID
type ExprKind = model.ExprKind
type ExprNode = model.ExprNode

const (
	ExprInvalid     = model.ExprInvalid
	ExprInteger     = model.ExprInteger
	ExprName        = model.ExprName
	ExprString      = model.ExprString
	ExprUnary       = model.ExprUnary
	ExprBinary      = model.ExprBinary
	ExprConditional = model.ExprConditional
	ExprCall        = model.ExprCall
	ExprArray       = model.ExprArray
)

type ExprReader interface {
	Valid(ExprID) bool
	Node(ExprID) ExprNode
	ArgAt(int) ExprID
	Symbol(SymbolID) string
}
