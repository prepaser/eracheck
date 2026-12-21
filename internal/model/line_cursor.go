package model

import "github.com/prepaser/eracheck/internal/runtimelex"

type LineCursor = runtimelex.LineCursor

func NewLineCursor(source string) LineCursor { return runtimelex.NewLineCursor(source) }

func SourceLines(source string) []string { return runtimelex.PhysicalLines(source) }
