package model

type FileID uint32
type StatementID uint32
type ExprID uint32
type SymbolID uint32
type StatementDetailID uint32
type OperandID uint32
type AssignmentID uint32
type CaseClauseID uint32
type ExpressionCallID uint32
type IndexUseID uint32
type FormTargetID uint32
type FormPartID uint32
type DeclarationID uint32
type FunctionHeaderID uint32

type SourceLocation struct {
	File         FileID
	Line, Column uint32
}

type Location struct {
	File         string
	Line, Column int
}

type SourceSpan struct {
	File           FileID
	Offset, Length uint32
}

type DiagnosticReason uint8

const (
	DiagnosticUnspecified DiagnosticReason = iota
	DiagnosticMethodType
	DiagnosticMethodCount
	DiagnosticArrayRank
	DiagnosticOperatorType
	DiagnosticFormattedWidth
)

type DiagnosticCandidate struct {
	Reason  DiagnosticReason
	At      Location
	Code    string
	Message string
}

type SuppressionAuditRecord struct {
	File           string `json:"file"`
	Line           int    `json:"line"`
	Column         int    `json:"column"`
	Code           string `json:"code"`
	Reason         string `json:"reason"`
	ContextLine    int    `json:"contextLine"`
	Shape          string `json:"shape"`
	SourceIdentity string `json:"sourceIdentity"`
	SourceSHA256   string `json:"sourceSHA256"`
}
