package frontend

// Availability and CanForbid stay separate so the common profile does not
// invent a rule where the runtimes disagree.
type variableSizeSpec struct {
	rank          int
	min           int
	max           int
	productMax    int64
	canForbid1824 bool
	canForbidEM   bool
	available1824 bool
	availableEM   bool
	resizable     bool
}

func oneDim(canForbid1824, canForbidEM bool) variableSizeSpec {
	return variableSizeSpec{rank: 1, min: 100, max: 1000000, productMax: 1000000,
		canForbid1824: canForbid1824, canForbidEM: canForbidEM,
		available1824: true, availableEM: true, resizable: true}
}

func localOneDim() variableSizeSpec {
	spec := oneDim(true, true)
	spec.min = 1
	return spec
}

func multiDim(rank int, productMax int64, canForbid bool) variableSizeSpec {
	return variableSizeSpec{rank: rank, min: 1, max: 1000000, productMax: productMax,
		canForbid1824: canForbid, canForbidEM: canForbid,
		available1824: true, availableEM: true, resizable: true}
}

func unavailable1824(spec variableSizeSpec) variableSizeSpec {
	spec.available1824 = false
	return spec
}

var frozenVariableSizeSpecs = func() map[string]variableSizeSpec {
	specs := map[string]variableSizeSpec{}
	add := func(spec variableSizeSpec, names ...string) {
		for _, name := range names {
			specs[name] = spec
		}
	}
	add(oneDim(true, true),
		"DAY", "MONEY", "ITEM", "FLAG", "TFLAG", "UP", "EJAC", "DOWN",
		"ASSI", "MASTER", "NOITEM", "LOSEBASE", "ASSIPLAY", "PREVCOM",
		"NOTUSE_14", "NOTUSE_15", "TIME", "ITEMSALES", "PLAYER", "NEXTCOM",
		"PBAND", "BOUGHT", "A", "B", "C", "D", "E", "F", "G", "H", "I",
		"J", "K", "L", "M", "N", "O", "P", "Q", "R", "S", "T", "U", "V",
		"W", "X", "Y", "Z", "ITEMPRICE", "GLOBAL", "SAVESTR", "STR", "TSTR",
		"GLOBALS", "BASE", "MAXBASE", "ABL", "TALENT", "EXP", "MARK", "PALAM",
		"SOURCE", "EX", "CFLAG", "JUEL", "RELATION", "EQUIP", "TEQUIP",
		"GOTJUEL", "NOWEX", "DOWNBASE", "CUP", "CDOWN", "TCVAR", "CSTR")
	add(oneDim(false, false), "PALAMLV", "EXPLV", "RESULT", "RESULTS", "TARGET", "SELECTCOM",
		"NOTUSE_1C", "NOTUSE_1D", "NOTUSE_38", "NOTUSE_39", "NOTUSE_3A", "NOTUSE_3B", "STAIN")
	add(oneDim(false, true), "COUNT")
	add(localOneDim(), "LOCAL", "ARG", "LOCALS", "ARGS")
	add(multiDim(2, 1000000, true), "CDFLAG", "DITEMTYPE", "DA", "DB", "DC", "DD", "DE")
	add(multiDim(3, 10000000, true), "TA", "TB")
	add(multiDim(2, 1000000, false), "CVAR2D", "CVARS2D", "REF2D", "REFS2D", "VAR2D", "VARS2D")
	add(multiDim(3, 10000000, false), "REF3D", "REFS3D", "VAR3D", "VARS3D")
	add(oneDim(false, false), "CVAR", "CVARS", "REF", "REFS", "VAR", "VARS")
	nameArrays := []string{
		"ABLNAME", "EXPNAME", "TALENTNAME", "PALAMNAME", "TRAINNAME", "MARKNAME", "ITEMNAME",
		"BASENAME", "SOURCENAME", "EXNAME", "EQUIPNAME", "TEQUIPNAME", "FLAGNAME", "TFLAGNAME",
		"CFLAGNAME", "TCVARNAME", "CSTRNAME", "STAINNAME", "CDFLAGNAME1", "CDFLAGNAME2",
		"STRNAME", "TSTRNAME", "SAVESTRNAME", "GLOBALNAME", "GLOBALSNAME",
	}
	add(oneDim(true, true), nameArrays...)
	add(unavailable1824(oneDim(false, true)), "DAYNAME", "TIMENAME", "MONEYNAME")
	add(variableSizeSpec{rank: 1, available1824: true, availableEM: true, resizable: false}, "RANDDATA", "RAND", "CHARANUM")
	return specs
}()

func lookupVariableSizeSpec(name, engine string) (variableSizeSpec, bool, bool) {
	spec, known := frozenVariableSizeSpecs[csvKey(name)]
	if !known {
		return variableSizeSpec{}, false, false
	}
	available := spec.available1824 && spec.availableEM
	switch engine {
	case "emuera-1824":
		available = spec.available1824
	case "emuera-em":
		available = spec.availableEM
	}
	return spec, available, true
}

func variableSizeCanForbid(spec variableSizeSpec, engine string) (bool, bool) {
	switch engine {
	case "emuera-1824":
		return spec.canForbid1824, true
	case "emuera-em":
		return spec.canForbidEM, true
	default:
		if spec.canForbid1824 != spec.canForbidEM {
			return false, false
		}
		return spec.canForbid1824, true
	}
}
