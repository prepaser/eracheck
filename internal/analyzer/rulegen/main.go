package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/prepaser/eracheck/internal/analyzer"
)

const checksDoc = "../../docs/checks.md"

func main() {
	check := flag.Bool("check", false, "check generated rule tables without writing")
	flag.Parse()
	b, err := os.ReadFile(checksDoc)
	if err != nil {
		panic(err)
	}
	text := string(b)
	for _, severity := range []analyzer.Severity{analyzer.Error, analyzer.Warn, analyzer.Info} {
		text = replace(text, severity)
	}
	if text == string(b) {
		return
	}
	if *check {
		fmt.Fprintln(os.Stderr, "docs/checks.md is stale. Run go generate ./internal/analyzer")
		os.Exit(1)
	}
	if err := os.WriteFile(checksDoc, []byte(text), 0o644); err != nil {
		panic(err)
	}
}

func replace(text string, severity analyzer.Severity) string {
	start := fmt.Sprintf("<!-- BEGIN GENERATED %s RULES -->", strings.ToUpper(string(severity)))
	end := fmt.Sprintf("<!-- END GENERATED %s RULES -->", strings.ToUpper(string(severity)))
	i, j := strings.Index(text, start), strings.Index(text, end)
	if i < 0 || j < i {
		panic("missing checks document rule markers for " + string(severity))
	}
	i += len(start)
	return text[:i] + "\n\n" + analyzer.RuleTableMarkdown(severity) + "\n" + text[j:]
}
