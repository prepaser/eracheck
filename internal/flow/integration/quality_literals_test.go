package integration

const (
	testDialogBody            = "dialog\n"
	testDialogHeader          = "@DIALOG\n"
	testConstLimitDeclaration = "#DIM CONST LIMIT = 0\n"
	testGlobalDeclarations    = "#DIM GLOBAL NUMBER\n#DIMS GLOBAL TEXT\n"
	testEngine1824            = "emuera-1824"
	testEngineEM              = "emuera-em"
	testFunctionDirective     = "#FUNCTION"
	testGlobalFile            = "global.erh"
	testGlobalsFile           = "globals.erh"
	testLazyConfigFile        = "lazyloading.cfg"
	testLazyDataFile          = "lazyloading.dat"
	testMacrosFile            = "macros.erh"

	testMainHeader           = "@MAIN\n"
	testReturnOne            = "RETURNF 1"
	testReturnZero           = "RETURNF 0"
	testVariableSizeFile     = "VariableSize.csv"
	testValuesAndErrorFormat = "%+v %v"
)
