package model

func PlainStringContainsOperand(source string, statement, operand TextRef, policy SyntaxPolicy) bool {
	if statement.Store != operand.Store || operand.Offset < statement.Offset {
		return false
	}
	start := uint64(operand.Offset - statement.Offset)
	end := start + uint64(operand.Length)
	if end > uint64(len(source)) {
		return false
	}
	cursor := NewSyntaxCursorWithPolicy(source, policy)
	for {
		token, ok := cursor.Next()
		if !ok {
			return false
		}
		if token.Kind != TokenString || token.Byte > 0 && source[token.Byte-1] == '@' {
			continue
		}
		left, right := uint64(token.Byte), uint64(token.Byte+token.Width)
		if start > left && end < right {
			return true
		}
	}
}
