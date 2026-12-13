package engine

import (
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
)

func issueLiteralReturnGate(function SummaryFunction, name string, value int, revision source.Revision) gate.LiteralReturnGate {
	input := gate.LiteralInput{Name: name, Value: value, Policy: function.NamePolicy, Syntax: function.SyntaxPolicy, Profile: function.Profile, Revision: revision}
	authorization, ok := summaryauth.IssueGateAuthorization(gate.LiteralAuthorizationInput(input))
	if !ok {
		return gate.LiteralReturnGate{}
	}
	return gate.CompileLiteral(input, authorization)
}
