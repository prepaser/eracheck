package runtimelex

import "unicode"

// LegacyCaseMappingAmbiguous identifies spellings affected by tested Unicode
// casing differences between the Go toolchain and legacy runtime components.
func LegacyCaseMappingAmbiguous(value string) bool {
	for _, r := range value {
		if r == '\u00b5' || r == '\u039c' || r >= 0x10000 && (unicode.ToUpper(r) != r || unicode.ToLower(r) != r) || r >= 0x0131 && unicode.Is(legacyCaseMappingDifferences, r) {
			return true
		}
	}
	return false
}

// Include both ends of each observed case mapping so reference lookup can
// account for either spelling. ASCII Turkish i is handled separately.
var legacyCaseMappingDifferences = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0131, Hi: 0x0131, Stride: 1},
		{Lo: 0x019B, Hi: 0x019B, Stride: 1},
		{Lo: 0x023F, Hi: 0x0240, Stride: 1},
		{Lo: 0x0252, Hi: 0x0252, Stride: 1},
		{Lo: 0x025C, Hi: 0x025C, Stride: 1},
		{Lo: 0x0261, Hi: 0x0261, Stride: 1},
		{Lo: 0x0264, Hi: 0x0266, Stride: 1},
		{Lo: 0x026A, Hi: 0x026A, Stride: 1},
		{Lo: 0x026C, Hi: 0x026C, Stride: 1},
		{Lo: 0x0282, Hi: 0x0282, Stride: 1},
		{Lo: 0x0287, Hi: 0x0287, Stride: 1},
		{Lo: 0x029D, Hi: 0x029E, Stride: 1},
		{Lo: 0x037F, Hi: 0x037F, Stride: 1},
		{Lo: 0x03F3, Hi: 0x03F3, Stride: 1},
		{Lo: 0x0412, Hi: 0x0412, Stride: 1},
		{Lo: 0x0414, Hi: 0x0414, Stride: 1},
		{Lo: 0x041E, Hi: 0x041E, Stride: 1},
		{Lo: 0x0421, Hi: 0x0422, Stride: 1},
		{Lo: 0x042A, Hi: 0x042A, Stride: 1},
		{Lo: 0x0462, Hi: 0x0462, Stride: 1},
		{Lo: 0x0524, Hi: 0x052F, Stride: 1},
		{Lo: 0x10C7, Hi: 0x10C7, Stride: 1},
		{Lo: 0x10CD, Hi: 0x10CD, Stride: 1},
		{Lo: 0x10D0, Hi: 0x10FA, Stride: 1},
		{Lo: 0x10FD, Hi: 0x10FF, Stride: 1},
		{Lo: 0x13A0, Hi: 0x13F5, Stride: 1},
		{Lo: 0x13F8, Hi: 0x13FD, Stride: 1},
		{Lo: 0x1C80, Hi: 0x1C8A, Stride: 1},
		{Lo: 0x1C90, Hi: 0x1CBA, Stride: 1},
		{Lo: 0x1CBD, Hi: 0x1CBF, Stride: 1},
		{Lo: 0x1D8E, Hi: 0x1D8E, Stride: 1},
		{Lo: 0x2C2F, Hi: 0x2C2F, Stride: 1},
		{Lo: 0x2C5F, Hi: 0x2C5F, Stride: 1},
		{Lo: 0x2C70, Hi: 0x2C70, Stride: 1},
		{Lo: 0x2C7E, Hi: 0x2C7F, Stride: 1},
		{Lo: 0x2CEB, Hi: 0x2CEE, Stride: 1},
		{Lo: 0x2CF2, Hi: 0x2CF3, Stride: 1},
		{Lo: 0x2D27, Hi: 0x2D27, Stride: 1},
		{Lo: 0x2D2D, Hi: 0x2D2D, Stride: 1},
		{Lo: 0xA64A, Hi: 0xA64A, Stride: 1},
		{Lo: 0xA660, Hi: 0xA661, Stride: 1},
		{Lo: 0xA698, Hi: 0xA69B, Stride: 1},
		{Lo: 0xA78D, Hi: 0xA78D, Stride: 1},
		{Lo: 0xA790, Hi: 0xA794, Stride: 1},
		{Lo: 0xA796, Hi: 0xA7AE, Stride: 1},
		{Lo: 0xA7B0, Hi: 0xA7DC, Stride: 1},
		{Lo: 0xA7F5, Hi: 0xA7F6, Stride: 1},
		{Lo: 0xAB53, Hi: 0xAB53, Stride: 1},
		{Lo: 0xAB70, Hi: 0xABBF, Stride: 1},
	},
}
