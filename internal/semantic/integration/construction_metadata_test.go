package integration

import "testing"

func TestPrivateInitializerConstructionMetadata(t *testing.T) {
	for _, test := range []struct {
		name, declaration, expression string
		fault                         bool
	}{
		{"character rank excess", "#DIM CHARADATA USER_C,1\n", "USER_C:0:0:0", false},
		{"character rank valid", "#DIM CHARADATA USER_C,1\n", "USER_C:0:0", true},
		{"character matrix missing", "#DIM CHARADATA USER_C,2,2\n", "USER_C:0:0", false},
		{"character matrix valid", "#DIM CHARADATA USER_C,2,2\n", "USER_C:0:0:0", true},
		{"system rank excess", "", "ITEMPRICE:0:0", false},
		{"system rank valid", "", "ITEMPRICE:0", true},
		{"system character rank excess", "", "BASE:0:0:0", false},
		{"system character rank valid", "", "BASE:0:0", true},
		{"system const write", "", "++ITEMPRICE:0", false},
		{"mutable write", "#DIM USER_Y\n", "++USER_Y", true},
		{"character string increment", "", "++NAME:0", false},
		{"character numeric increment", "", "++BASE:0:0", true},
		{"unknown constant string value", "", "ITEMNAME:0+1", false},
		{"character string binary", "", "NAME:0+1", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_X\n" + test.declaration,
				"main.erb":   "@TEST\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X)," + test.expression + "\nRETURN\n@CHECK(ARG:0=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("later default fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestPrivateCharacterSelectorRequiresTarget(t *testing.T) {
	for _, test := range []struct {
		config string
		fault  bool
	}{
		{"YES", false},
		{"NO", true},
	} {
		t.Run(test.config, func(t *testing.T) {
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"emuera.config": "Do not auto-complete arguments for character variables:" + test.config + "\n",
				"global.erh":    "#DIM USER_X\n",
				"main.erb":      "@TEST\n#DIM USER_P,2=GETNUM(ITEMPRICE,\"\",++USER_X),BASE:0\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != test.fault {
				t.Fatalf("later default fault = %v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}
