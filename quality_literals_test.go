package main

const (
	testMainFile            = "main.erb"
	testFormatFlag          = "-format"
	testSourceFile          = "source.erb"
	testFailLevelFlag       = "-fail-level"
	testPrintLevelFlag      = "-print-level"
	testExcludeFlag         = "-exclude"
	testExplainFlag         = "-explain"
	testListRulesFlag       = "-list-rules"
	testCLIErrorFormat      = "code=%d stderr=%q"
	testUnreachableFunction = "@MAIN\nRETURN\nPRINTL dead\n"
)
