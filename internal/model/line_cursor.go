package model

import "strings"

type LineCursor struct {
	source string
	offset int
	line   int
	done   bool
}

func NewLineCursor(source string) LineCursor {
	return LineCursor{source: source, line: 1}
}

func (c *LineCursor) Next() (string, int, bool) {
	text, line, _, _, ok := c.NextSpan()
	return text, line, ok
}

func (c *LineCursor) NextSpan() (string, int, uint32, uint32, bool) {
	if c.done {
		return "", 0, 0, 0, false
	}
	start, line := c.offset, c.line
	next := strings.IndexAny(c.source[start:], "\r\n")
	if next < 0 {
		c.done = true
		return c.source[start:], line, uint32(start), uint32(len(c.source) - start), true
	}
	terminator := start + next
	end := terminator
	advance := 1
	if c.source[terminator] == '\r' && terminator+1 < len(c.source) && c.source[terminator+1] == '\n' {
		advance = 2
	}
	c.offset, c.line = terminator+advance, line+1
	if c.offset >= len(c.source) {
		c.done = true
	}
	return c.source[start:end], line, uint32(start), uint32(end - start), true
}

func SourceLines(source string) []string {
	cursor := NewLineCursor(source)
	lines := make([]string, 0, strings.Count(source, "\n")+1)
	for {
		line, _, ok := cursor.Next()
		if !ok {
			return lines
		}
		lines = append(lines, line)
	}
}
