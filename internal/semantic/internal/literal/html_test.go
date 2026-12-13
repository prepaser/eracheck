package literal_test

import (
	"testing"

	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func TestHTMLAttributeEscapesMatchNativeStringPass(t *testing.T) {
	for _, source := range []string{
		`<nobr><button value='x' pos='\1'>x</button></nobr>`,
		`<p align='\left'>x</p>`,
		`<font color='\red'>x</font>`,
		`<font color='\#fff'>x</font>`,
		`<button title='a\'b'>x</button>`,
		`<clearbutton notooltip='\false'>x</clearbutton>`,
	} {
		if literal.HTMLInvalid(source) {
			t.Errorf("native-valid escaped HTML %q was rejected", source)
		}
	}
}

func TestHTMLAttributeEscapesKeepNativeFailures(t *testing.T) {
	for _, source := range []string{
		`<nobr><button value='x' pos='\s'>x</button></nobr>`,
		`<p align='\s'>x</p>`,
		`<font color='\q'>x</font>`,
		`<button title='x\'>x</button>`,
		`<clearbutton notooltip='&amp;false'>x</clearbutton>`,
	} {
		if !literal.HTMLInvalid(source) {
			t.Errorf("native-invalid escaped HTML was accepted: %q", source)
		}
	}
}

func TestHTMLNativeTagAndAttributeState(t *testing.T) {
	for _, source := range []string{
		`<button><font face='x'></button></font>`,
		`<font face='x'><button></font></button>`,
		`<p align='left'><p align='right'></p>`,
		`<div size='1,1' depth='0' depth='1'></div>`,
		`<div size='1,1' display='absolute' display='relative'></div>`,
		`<button value='1' pos='0'></button>`,
		"<button pos='0'>\n</button>",
		`<nobr><button value='1' pos='0'>x</button></nobr>`,
		`<p align='left'><nobr><button value='1' pos='0'>x</button></nobr></p>`,
		`<div width=' 1' height='1'></div>`,
		`&#+65;&#x+41;&#x0x41;&#-0;`,
	} {
		if literal.HTMLInvalid(source) {
			t.Errorf("native-valid HTML %q was rejected", source)
		}
	}
	for _, source := range []string{
		`<nobr><p align='left'></p></nobr>`,
		`<nobr></nobr><nobr></nobr>`,
		`<p align='left'></p><p align='left'></p>`,
		`<div size='1,1' depth='1' depth='0'></div>`,
		`<div size='1,1' display='invalid' display='relative'></div>`,
		`<div size='1,1' rect='0,0,2,2'></div>`,
		`<div width='1' height='1' size='2,2'></div>`,
		`<button value='1' pos='0'>x</button>`,
		`<p align='center'><nobr><button value='1' pos='0'>x</button></nobr></p>`,
		"<button pos='\u00a01'></button>",
		"<div width='\u00a01' height='1'></div>",
		`<font color='grey'></font>`,
		`<font color='captiontext'></font>`,
		`&#x-0;`,
		`&#x0x+41;`,
		`<clearbutton notooltip='bad' notooltip='true'>`,
	} {
		if !literal.HTMLInvalid(source) {
			t.Errorf("native-invalid HTML %q was accepted", source)
		}
	}
}
