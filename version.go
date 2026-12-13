package main

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var versionText string

func version() string { return strings.TrimSpace(versionText) }
