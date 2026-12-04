package scan

import (
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	own := New(Config{ContactURL: "https://example.invalid/"})
	if ua := own.UserAgent(); ua != "pqc-check/"+Version+" (+https://example.invalid/)" {
		t.Errorf("UserAgent = %q", ua)
	}
	if b := own.SSHBanner(); !strings.HasPrefix(b, "SSH-2.0-PQCCheck_") {
		t.Errorf("SSHBanner = %q", b)
	}
	if n := own.scannerName(); n != "pqc-check "+Version {
		t.Errorf("scanner name = %q", n)
	}

	app := New(Config{Name: "PQC-Inspector", AppVersion: "1.0.0", ContactURL: "https://example.invalid/"})
	if ua := app.UserAgent(); ua != "PQC-Inspector/1.0.0 (+https://example.invalid/)" {
		t.Errorf("embedded UserAgent = %q", ua)
	}
	if b := app.SSHBanner(); b != "SSH-2.0-PQCInspector_1.0.0 scanner +https://example.invalid/" {
		t.Errorf("embedded SSHBanner = %q", b)
	}
	if n := app.scannerName(); n != "pqc-inspector 1.0.0 (pqc-check "+Version+")" {
		t.Errorf("embedded scanner name = %q", n)
	}
	// RFC 4253 §4.2: no '-' or spaces in the software version.
	if b := New(Config{AppVersion: "1.2.3-rc 1"}).SSHBanner(); b != "SSH-2.0-PQCCheck_1.2.3.rc_1" {
		t.Errorf("version sanitising: %q", b)
	}
}
