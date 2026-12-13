package literal

import "testing"

func TestRegexNumericReferencesNormalizeLeadingZeroes(t *testing.T) {
	for _, pattern := range []string{
		`(a)\k<01>`,
		`(?<1>a)\k<01>`,
		`(a)(?<-01>x)`,
		`(?<a-00>x)`,
		`(?<-000>x)`,
		`(a)\k<1>`,
	} {
		if RegexInvalid(pattern) {
			t.Errorf("native-valid numeric group reference was rejected: %q", pattern)
		}
	}
}

func TestRegexInlineOptionSigns(t *testing.T) {
	for _, pattern := range []string{`(?+)`, `(?+i)`, `(?+i:a)`, `(?-)`, `(?-x+x)#`, `(?-n+n)(?<a>a)\k<a>`} {
		if RegexInvalid(pattern) {
			t.Errorf("native-valid inline options were rejected: %q", pattern)
		}
	}
	for _, pattern := range []string{`(?)`, `(?z)`, `(?+z:a)`} {
		if !RegexInvalid(pattern) {
			t.Errorf("invalid inline options were accepted: %q", pattern)
		}
	}
}

func TestRegexCharacterClassHyphens(t *testing.T) {
	for _, pattern := range []string{`[^-[b]`, `[a-b-#]-a`, `[-[b]`, `[a-b-c]`, `[\--#]`, `[\--\d]`, `[##--[]`, `[a-z-[aeiou]]`, `[--a]`, `[a-[b]]`} {
		if RegexInvalid(pattern) {
			t.Errorf("native-valid character class was rejected: %q", pattern)
		}
	}
	for _, pattern := range []string{`[z-a]`, `[a-#]`, `[z-\d]`, `[a-z-[aeiou]`, `[--#]`, `[a-[]]`} {
		if !RegexInvalid(pattern) {
			t.Errorf("invalid character class was accepted: %q", pattern)
		}
	}
}

func TestRegexNumericConditionsNormalizeLeadingZeroes(t *testing.T) {
	for _, pattern := range []string{
		`(a)(?(01)b|c)`,
		`(?(00)b|c)`,
		`(?(000)b|c)`,
		`(a)(?(1)b|c)`,
		`(?(0)b|c)`,
	} {
		if RegexInvalid(pattern) {
			t.Errorf("native-valid numeric condition was rejected: %q", pattern)
		}
	}
	for _, pattern := range []string{
		`(?(01)b|c)`,
		`(a)(?(2)b|c)`,
	} {
		if !RegexInvalid(pattern) {
			t.Errorf("undefined numeric condition was accepted: %q", pattern)
		}
	}
}
