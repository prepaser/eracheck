package contracts

type ValidationPhase uint8

const (
	ValidationParse ValidationPhase = iota
	ValidationBuild
	ValidationExecute
)

func MethodValueValidationPhase(constantFold bool) ValidationPhase {
	if constantFold {
		return ValidationBuild
	}
	return ValidationExecute
}
