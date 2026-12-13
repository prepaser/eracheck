package model

type TokenKind uint8

const (
	TokenWord TokenKind = iota
	TokenString
	TokenPunct
)

type StatementKind uint8

const (
	StatementEmpty StatementKind = iota
	StatementCommand
	StatementFunction
	StatementLabel
	StatementDirective
)

type Statement struct {
	Kind         StatementKind
	Text         string
	Command      string
	Operands     string
	OperandStart uint32
	Name         string
	Target       string
	First        string
	FirstKind    TokenKind
	TokenCount   uint16
}
