package model

type ArgumentReduction string

type RuntimeSettings struct {
	Engine                      string
	Loaded                      bool
	SPCharacters                TriState
	SearchSubdirectories        TriState
	UseRenameFile               TriState
	UseReplaceFile              TriState
	SortWithFilename            TriState
	UseERD                      TriState
	IgnoreCase                  TriState
	CompatiFunctionNoignoreCase TriState
	CompatiRAND                 TriState
	CompatiCallEvent            TriState
	SystemAllowFullSpace        TriState
	SystemIgnoreTripleSymbol    TriState
	AutoConvertArguments        TriState
	AllowOmittedArguments       TriState
	AllowFunctionOverloading    TriState
	WarnFunctionOverloading     TriState
	SystemNoTarget              TriState
	SystemIgnoreStringSet       TriState
	SystemSaveInBinary          TriState
	VarsizeDimConfig            TriState
	TextDrawingMode             string
	FontSize                    int
	FontSizeKnown               bool
	DefaultPBAND                int
	DefaultPBANDKnown           bool
	ReplaceContinuationBR       string
	ReduceArgumentOnLoad        ArgumentReduction
}

func (s RuntimeSettings) FullWidthSpaceEnabled() bool {
	return s.SystemAllowFullSpace == TriEnabled || !s.Loaded && s.SystemAllowFullSpace != TriDisabled
}

func (s RuntimeSettings) EffectiveFontSize() (int, bool) {
	size := s.FontSize
	if size == 0 {
		size = 18
	}
	if size < 8 {
		size = 8
	}
	return size, s.FontSizeKnown
}

func (s RuntimeSettings) FunctionCaseSensitive() bool {
	if s.IgnoreCase == TriDisabled {
		return true
	}
	if s.Engine == "emuera-em" {
		return false
	}
	if s.Engine == "common" && s.CompatiFunctionNoignoreCase == TriEnabled {
		return false
	}
	return s.CompatiFunctionNoignoreCase == TriEnabled
}

func (s RuntimeSettings) FunctionCaseKnown() bool {
	if !s.Loaded || s.IgnoreCase == TriUnknown {
		return false
	}
	if s.IgnoreCase == TriDisabled {
		return true
	}
	return s.Engine == "emuera-em" || s.Engine == "common" && s.CompatiFunctionNoignoreCase == TriDisabled ||
		s.Engine != "common" && s.CompatiFunctionNoignoreCase != TriUnknown
}

func (s RuntimeSettings) AbstractNamesSupported() bool {
	if !s.Loaded {
		return true
	}
	return s.IgnoreCase != TriUnknown && s.FunctionCaseKnown()
}
