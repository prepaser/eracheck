package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

type whitespaceFieldCursor struct {
	cursor model.WhitespaceFieldCursor
}

func newWhitespaceFieldCursor(source string) whitespaceFieldCursor {
	return whitespaceFieldCursor{cursor: model.NewWhitespaceFieldCursor(source)}
}

func (c *whitespaceFieldCursor) Next() (string, int, int, bool) {
	return c.cursor.Next()
}

func whitespaceFieldCount(source string) int {
	return model.WhitespaceFieldCount(source)
}

func compactWhitespaceFields(source string) string {
	return model.CompactWhitespaceFields(source)
}

type Token struct {
	Kind        model.TokenKind `json:"-"`
	Text        string          `json:"-"`
	byte, width int
}

type syntaxCursor struct {
	cursor model.SyntaxCursor
}

func NewSyntaxCursor(source string) syntaxCursor {
	return syntaxCursor{cursor: model.NewSyntaxCursor(source)}
}

func (c *syntaxCursor) Next() (Token, bool) {
	current, ok := c.cursor.Next()
	return Token{Kind: current.Kind, Text: current.Text, byte: current.Byte, width: current.Width}, ok
}

func ForEachSyntaxToken(source string, visit func(Token) bool) {
	cursor := NewSyntaxCursor(source)
	for {
		current, ok := cursor.Next()
		if !ok || !visit(current) {
			return
		}
	}
}

func lexLine(source string) []Token {
	var out []Token
	ForEachSyntaxToken(source, func(current Token) bool {
		out = append(out, current)
		return true
	})
	return out
}

type SyntaxStatement struct {
	Kind       model.StatementKind `json:"-"`
	Text       string              `json:"-"`
	Command    string              `json:"-"`
	Operands   string              `json:"-"`
	Name       string              `json:"-"`
	Target     string              `json:"-"`
	first      string
	firstKind  model.TokenKind
	TokenCount uint16 `json:"-"`
}

func ParseStatement(raw string) SyntaxStatement {
	return StatementFromModel(model.ParseStatement(raw))
}

func StatementFromModel(parsed model.Statement) SyntaxStatement {
	return SyntaxStatement{
		Kind: model.StatementKind(parsed.Kind), Text: parsed.Text, Command: parsed.Command,
		Operands: parsed.Operands, Name: parsed.Name, Target: parsed.Target, first: parsed.First,
		firstKind: model.TokenKind(parsed.FirstKind), TokenCount: parsed.TokenCount,
	}
}

func (s SyntaxStatement) LeadingToken() (Token, bool) {
	if s.first != "" {
		return Token{Kind: s.firstKind, Text: s.first}, true
	}
	return Token{}, false
}

func IsStaticCall(cmd string) bool {
	return contracts.ExecutionFor(cmd).Call == contracts.CallStatic
}

func FirstTargetSource(source string) string {
	cursor := NewSyntaxCursor(source)
	first, ok := cursor.Next()
	if !ok || first.Kind != model.TokenWord {
		return ""
	}
	return first.Text
}

type expressionCall struct {
	Target string   `json:"-"`
	Args   []string `json:"-"`
}

func StatementExprCalls(s SyntaxStatement) []expressionCall {
	if s.Kind == model.StatementFunction || RawTextCommand(s) {
		return nil
	}
	var out []expressionCall
	cursor := NewSyntaxCursor(s.Text)
	previous, hasPrevious, index := Token{}, false, 0
	for {
		current, ok := cursor.Next()
		if !ok {
			break
		}
		out = appendExpressionCall(out, s, previous, hasPrevious, current, index)
		previous, hasPrevious, index = current, true, index+1
	}
	return out
}

func appendExpressionCall(out []expressionCall, s SyntaxStatement, previous Token, hasPrevious bool, current Token, index int) []expressionCall {
	if !hasPrevious || previous.Kind != model.TokenWord || current.Text != "(" || index <= 1 || previous.Text == "'" || (s.Target != "" && previous.Text == s.Target) {
		return out
	}
	open := current.byte
	end := MatchingParen(s.Text[open:])
	if end < 0 {
		return out
	}
	args := SplitArguments(s.Text[open+1 : open+end])
	if len(args) == 1 && TrimSourceSpace(args[0]) == "" {
		args = nil
	}
	return append(out, expressionCall{Target: previous.Text, Args: args})
}
