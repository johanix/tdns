package core

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// The vector checks are a second opinion on the draft's vectors, so they must
// not be more lenient than the codec: Go's base64 decoder skips CR and LF
// even in strict mode.
func TestJWKVectorBytesOfRejectsCRLF(t *testing.T) {
	good := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, ws := range []string{"\n", "\r", "\r\n"} {
		s := &jwkVectorState{str: map[string]string{"x": good[:10] + ws + good[10:]}}
		if b, err := s.bytesOf("x"); err == nil {
			t.Errorf("bytesOf accepted a CR or LF inside the value (%q), decoded %d octets", ws, len(b))
		}
	}
	s := &jwkVectorState{str: map[string]string{"x": good}}
	if b, err := s.bytesOf("x"); err != nil || len(b) != 32 {
		t.Errorf("bytesOf on a clean value: %d octets, %v", len(b), err)
	}
}

// Metadata that "dnskey-parameter" rejects must not reach a step that then
// passes: flags 65792 narrows to 256 and protocol 259 to 3, which is what the
// Ed25519 vector's RR says.
func TestDNSSECJWKVectorRejectedMetadataDoesNotFlow(t *testing.T) {
	ed := jwkVectors[2]
	for _, c := range []struct{ name, from, to string }{
		{"flags 65792 narrows to 256", `"flags": 256`, `"flags": 65792`},
		{"protocol 259 narrows to 3", `"protocol": 3`, `"protocol": 259`},
		{"algorithm 271 narrows to 15", `"algorithm": 15`, `"algorithm": 271`},
	} {
		t.Run(c.name, func(t *testing.T) {
			orig := string(readJWKVectorFile(t, ed.name+".json"))
			edited := strings.Replace(orig, c.from, c.to, 1)
			if edited == orig {
				t.Fatal("edit changed nothing; the test text is out of date")
			}
			s, err := loadJWKVector(ed, []byte(edited), string(readJWKVectorFile(t, ed.dnskeyFile)))
			if err != nil {
				t.Fatal(err)
			}
			if s.checkDNSKEYParameter() == nil {
				t.Fatal("dnskey-parameter accepted the edited metadata")
			}
			if err := s.checkRebuild(); err == nil {
				t.Error("rebuild-dnskey passed on metadata that dnskey-parameter rejected")
			}
		})
	}
}

// The search that names the members behind a thumbprint is a failure-message
// helper; many members must not turn it into 2^n work.
func TestJWKVectorThumbprintSearchIsBounded(t *testing.T) {
	s := &jwkVectorState{str: map[string]string{}}
	for i := 0; i < 20; i++ {
		s.str[fmt.Sprintf("m%02d", i)] = "x"
	}
	got := s.findThumbprintSet("not-a-thumbprint")
	if !strings.Contains(got, "too many") {
		t.Errorf("findThumbprintSet over 20 members did the full search: %q", got)
	}
}

// Every step must give the same answer when it is the only one selected
// (go test -run '.../keytag') as in the full run, which runs
// "dnskey-parameter" first.
func TestDNSSECJWKVectorStepsRunAlone(t *testing.T) {
	for _, vec := range jwkVectors {
		for _, st := range jwkVectorSteps {
			t.Run(vec.name+"/"+st.name, func(t *testing.T) {
				s := newJWKVectorRun(t, vec)
				if st.name == "private-matches-public" && !vec.private {
					t.Skip("public vector")
				}
				if err := st.run(s); err != nil {
					if _, known := jwkVectorKnownBad[vec.name+"/"+st.name]; !known {
						t.Errorf("step %s on its own: %v", st.name, err)
					}
				}
			})
		}
	}
}
