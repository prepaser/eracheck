package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type sourceTokenCursor struct{ impl *pksyntax.TokenCursor }

func newSourceTokenCursor(source string) sourceTokenCursor {
	return newSourceTokenCursorWithPolicy(source, defaultSyntaxPolicy())
}

func newSourceTokenCursorWithPolicy(source string, policy policy2.SyntaxPolicy) sourceTokenCursor {
	return sourceTokenCursor{impl: pksyntax.NewTokenCursor(source, policy)}
}

func (c *sourceTokenCursor) peek() (string, bool)  { return c.impl.Peek() }
func (c *sourceTokenCursor) pop() (string, bool)   { return c.impl.Pop() }
func (c *sourceTokenCursor) take(want string) bool { return c.impl.Take(want) }
func (c *sourceTokenCursor) done() bool            { return c.impl.Done() }

func sourceOperator(operators []string, want string) bool {
	for _, operator := range operators {
		if operator == want {
			return true
		}
	}
	return false
}

func parseSourceInteger(token string) (int, bool) { return pksyntax.ParseInteger(token) }
func decodeSourceString(source string) string     { return pksyntax.DecodeString(source) }
