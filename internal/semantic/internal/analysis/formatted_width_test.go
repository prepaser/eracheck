package analysis

import (
	"strings"
	"testing"
)

func TestFormattedLoaderWidthAndAlignment(t *testing.T) {
	for _, tc := range []struct {
		form               string
		fault, nonconstant bool
	}{
		{`@"{1,5}"`, false, false},
		{`@"{1,5,LEFT}"`, false, false},
		{`@"{1,5,RIGHT}"`, false, false},
		{`@"{STRLENS("}"),5}"`, false, false},
		{`@"{1,1/0}"`, true, false},
		{`@"{1,USER_X}"`, false, true},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=1\n", "main.erb": "@USER_A(ARGS=" + tc.form + ")\nRETURN\n"})
		fault, nonconstant := false, false
		for _, c := range result.Candidates {
			if c.At.Line == 1 && c.Code == "ERA176" {
				fault = fault || strings.Contains(c.Message, "division or remainder by zero")
				nonconstant = nonconstant || strings.Contains(c.Message, "not a compile-time term")
			}
		}
		if fault != tc.fault || nonconstant != tc.nonconstant {
			t.Errorf("%s: fault=%v nonconstant=%v, want %v/%v; candidates=%#v", tc.form, fault, nonconstant, tc.fault, tc.nonconstant, result.Candidates)
		}
	}
}

func TestFormattedGlobalWidthAndAlignment(t *testing.T) {
	for _, tc := range []struct {
		form string
		want bool
	}{
		{`@"{1,5}"`, false},
		{`@"{1,5,LEFT}"`, false},
		{`@"{STRLENS("}"),5,RIGHT}"`, false},
		{`@"{1,1/0}"`, true},
		{`@"{1,USER_X}"`, true},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=1\n#DIMS USER_S=" + tc.form + "\n"})
		if got := hasInitialValueCandidate(result, "ERA170", 2); got != tc.want {
			t.Errorf("%s: fault=%v want=%v; candidates=%#v", tc.form, got, tc.want, result.Candidates)
		}
	}
}
