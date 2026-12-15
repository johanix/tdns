package tdns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// validChildKeyRR returns a well-formed KEY RR string (ED25519) suitable for a
// structurally-valid child key in the truststore.
func validChildKeyRR(t *testing.T) string {
	t.Helper()
	rr, err := dns.NewRR("child.example. 3600 IN KEY 256 3 15 " + base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatalf("build KEY RR: %v", err)
	}
	return rr.String()
}

// TestBootstrapCeremony pins the recognition of the self-signed key-bootstrap
// ceremony: exactly one ADD (class INET) KEY, optionally with a single
// "DEL <same-name> ANY KEY". Anything else is not a ceremony.
func TestBootstrapCeremony(t *testing.T) {
	addKeyRR, err := dns.NewRR(validChildKeyRR(t))
	if err != nil {
		t.Fatalf("build ADD KEY: %v", err)
	}
	addKey := addKeyRR.(*dns.KEY)
	delAnyKey := &dns.ANY{Hdr: dns.RR_Header{Name: "child.example.", Rrtype: dns.TypeKEY, Class: dns.ClassANY}}
	delOther := &dns.ANY{Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeKEY, Class: dns.ClassANY}}
	ns, err := dns.NewRR("child.example. 3600 IN NS ns1.example.")
	if err != nil {
		t.Fatalf("build NS: %v", err)
	}

	t.Run("single ADD KEY, no DEL", func(t *testing.T) {
		k, hasDel, ok := bootstrapCeremony([]dns.RR{addKey})
		if !ok || hasDel || k == nil {
			t.Fatalf("ok=%v hasDel=%v k=%v, want ok=true hasDel=false", ok, hasDel, k)
		}
	})
	t.Run("DEL ANY KEY + ADD KEY", func(t *testing.T) {
		k, hasDel, ok := bootstrapCeremony([]dns.RR{delAnyKey, addKey})
		if !ok || !hasDel || k == nil {
			t.Fatalf("ok=%v hasDel=%v, want ok=true hasDel=true", ok, hasDel)
		}
	})
	t.Run("DEL only (no ADD) is not a ceremony", func(t *testing.T) {
		if _, _, ok := bootstrapCeremony([]dns.RR{delAnyKey}); ok {
			t.Error("a bare DEL-ANY-KEY must not be recognized as a ceremony")
		}
	})
	t.Run("two ADD KEYs is not a ceremony", func(t *testing.T) {
		if _, _, ok := bootstrapCeremony([]dns.RR{addKey, addKey}); ok {
			t.Error("two ADD KEYs must not be a ceremony")
		}
	})
	t.Run("DEL name != ADD name is not a ceremony", func(t *testing.T) {
		if _, _, ok := bootstrapCeremony([]dns.RR{delOther, addKey}); ok {
			t.Error("mismatched DEL/ADD owner must not be a ceremony")
		}
	})
	t.Run("extra unrelated RR is not a ceremony", func(t *testing.T) {
		if _, _, ok := bootstrapCeremony([]dns.RR{addKey, ns}); ok {
			t.Error("an extra unrelated RR must not be a ceremony")
		}
	})
}

func addChildKey(t *testing.T, kdb *KeyDB, name string, keyid int, keyRR string, validated, trusted bool) {
	t.Helper()
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: name, Keyid: keyid, KeyRR: keyRR, Validated: validated, Trusted: trusted,
	}); err != nil {
		t.Fatalf("add child key %d: %v", keyid, err)
	}
}

func listChildKeyids(t *testing.T, kdb *KeyDB, name string) map[int]bool {
	t.Helper()
	tr, err := kdb.Sig0TrustMgmt(nil, TruststorePost{Command: "child-sig0-mgmt", SubCommand: "list"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	out := map[int]bool{}
	prefix := name + "::"
	for mk := range tr.ChildSig0keys {
		if strings.HasPrefix(mk, prefix) {
			if id, err := strconv.Atoi(strings.TrimPrefix(mk, prefix)); err == nil {
				out[id] = true
			}
		}
	}
	return out
}

// addKnownChildKey stores keyid as a bootstrap UPDATE does: known, not
// trusted, carrying the bootstrap's DEL ANY KEY when replacesOthers.
func addKnownChildKey(t *testing.T, kdb *KeyDB, name string, keyid int, keyRR string, replacesOthers bool) {
	t.Helper()
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: name, Keyid: keyid, KeyRR: keyRR, ReplacesOthers: replacesOthers,
	}); err != nil {
		t.Fatalf("add known child key %d: %v", keyid, err)
	}
}

// The DEL ANY KEY of a bootstrap UPDATE takes effect when, and only when, the
// new key is promoted to trusted (-03 §"Bootstrapping the Child's Key": "MUST
// NOT delete any old keys until the new key has been validated"). Kept on the
// key's row, so the promotion applies it in the same transaction.
func TestBootstrapDelAnyKeyTakesEffectAtPromotion(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addChildKey(t, kdb, child, 111, keyRR, true, true) // the child's trusted key
	addKnownChildKey(t, kdb, child, 222, keyRR, true)  // bootstrap with DEL ANY KEY

	if keys := listChildKeyids(t, kdb, child); !keys[111] || !keys[222] {
		t.Fatalf("before promotion both keys must be held; have 111=%v 222=%v", keys[111], keys[222])
	}

	promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}, sig0MethodAtApex)
	if err != nil || !promoted {
		t.Fatalf("promoteVerifiedChildKey = %v, %v; want true, nil", promoted, err)
	}
	keys := listChildKeyids(t, kdb, child)
	if keys[111] {
		t.Error("old key 111 should have been removed by the bootstrap's DEL ANY KEY")
	}
	if !keys[222] {
		t.Fatal("the promoted key 222 must be retained")
	}
	k, _ := trustStoreEntry(t, kdb, child, 222)
	if !k.Trusted || k.Method != sig0MethodAtApex {
		t.Errorf("key 222: trusted=%v method=%q, want trusted, method %q", k.Trusted, k.Method, sig0MethodAtApex)
	}
}

// A key promoted without a bootstrap DEL ANY KEY on its row evicts nothing.
// This is the invariant that stops a self-signed UPDATE from becoming an
// eviction primitive.
func TestPromotionWithoutDelAnyKeyKeepsOtherKeys(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addChildKey(t, kdb, child, 111, keyRR, true, true)
	addKnownChildKey(t, kdb, child, 222, keyRR, false)

	if promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}, sig0MethodViaNs); err != nil || !promoted {
		t.Fatalf("promoteVerifiedChildKey = %v, %v; want true, nil", promoted, err)
	}
	keys := listChildKeyids(t, kdb, child)
	if !keys[111] || !keys[222] {
		t.Errorf("no key may be removed when the bootstrap carried no DEL ANY KEY; have 111=%v 222=%v", keys[111], keys[222])
	}
}

// A promotion that matches no known key -- the key was evicted, deleted, or
// trusted meanwhile -- applies no replacement. It used to: the cleanup ran
// from a marker in memory whether or not the promotion had updated a row.
func TestPromotionMatchingNoKnownKeyAppliesNoReplacement(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addChildKey(t, kdb, child, 111, keyRR, true, true)
	addKnownChildKey(t, kdb, child, 222, keyRR, true)

	if promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 333, keyRR: keyRR}, sig0MethodAtApex); err != nil || promoted {
		t.Fatalf("promoting a key that is not held = %v, %v; want false, nil", promoted, err)
	}
	if keys := listChildKeyids(t, kdb, child); !keys[111] || !keys[222] {
		t.Errorf("a promotion of no key removed keys; have 111=%v 222=%v", keys[111], keys[222])
	}

	// An operator trusted 111's sibling first, without its replacement
	// pending any more: the automatic promotion that follows finds it
	// trusted and does nothing.
	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET trusted=1, replaces_others=0 WHERE zonename=? AND keyid=?`, child, 222); err != nil {
		t.Fatal(err)
	}
	addChildKey(t, kdb, child, 444, keyRR, true, true)
	if promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}, sig0MethodAtApex); err != nil || promoted {
		t.Fatalf("promoting a key already trusted = %v, %v; want false, nil", promoted, err)
	}
	if keys := listChildKeyids(t, kdb, child); !keys[111] || !keys[444] {
		t.Errorf("a promotion of a trusted key removed keys; have 111=%v 444=%v", keys[111], keys[444])
	}
}

// "truststore sig0 trust" is a promotion too: it applies the bootstrap's DEL ANY
// KEY, and records the method as manual.
func TestOperatorTrustAppliesTheBootstrapDelAnyKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addChildKey(t, kdb, child, 111, keyRR, true, true)
	addKnownChildKey(t, kdb, child, 222, keyRR, true)

	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "trust", Keyname: child, Keyid: 222,
	}); err != nil {
		t.Fatalf("trust: %v", err)
	}
	keys := listChildKeyids(t, kdb, child)
	if keys[111] || !keys[222] {
		t.Errorf("after the operator's trust: 111=%v 222=%v, want 111 removed and 222 kept", keys[111], keys[222])
	}
	if k, _ := trustStoreEntry(t, kdb, child, 222); !k.Trusted || k.Method != sig0MethodManual {
		t.Errorf("key 222: trusted=%v method=%q, want trusted, method %q", k.Trusted, k.Method, sig0MethodManual)
	}
}

// The unsigned method never supersedes a key trusted another way: its
// promotion is refused, as final, while such a key is held.
func TestUnsignedNeverSupersedesAKeyTrustedAnotherWay(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addChildKey(t, kdb, child, 111, keyRR, true, true)
	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET method=? WHERE zonename=? AND keyid=?`, sig0MethodAtApex, child, 111); err != nil {
		t.Fatal(err)
	}
	addKnownChildKey(t, kdb, child, 222, keyRR, true)

	promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}, sig0MethodUnsigned)
	if promoted || !errors.Is(err, errUnsignedSupersedes) || !errors.Is(err, errChildKeyFinal) {
		t.Fatalf("unsigned promotion beside an at-apex key = %v, %v; want refused, final", promoted, err)
	}
	if k, _ := trustStoreEntry(t, kdb, child, 222); k.Trusted {
		t.Error("key 222 was trusted although the unsigned method may not supersede key 111")
	}
	if keys := listChildKeyids(t, kdb, child); !keys[111] {
		t.Error("the refused promotion applied the DEL ANY KEY")
	}

	// A key the unsigned method trusted is no obstacle to another.
	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET method=? WHERE zonename=? AND keyid=?`, sig0MethodUnsigned, child, 111); err != nil {
		t.Fatal(err)
	}
	if promoted, err := kdb.promoteVerifiedChildKey(childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}, sig0MethodUnsigned); err != nil || !promoted {
		t.Fatalf("unsigned promotion beside an unsigned key = %v, %v; want true, nil", promoted, err)
	}
	if k, _ := trustStoreEntry(t, kdb, child, 222); k.Method != sig0MethodUnsigned || k.DnssecValidated {
		t.Errorf("key 222: method=%q dnssecvalidated=%v, want unsigned and not DNSSEC-validated", k.Method, k.DnssecValidated)
	}
}

// A DEL-ANY-KEY record carries RDLENGTH=0 (RFC 2136 §2.5.2). Classifying on
// Class+Type alone would accept a record with RDATA as a wholesale "delete
// every KEY at this name".
func TestBootstrapCeremonyRejectsDelAnyKeyWithRdata(t *testing.T) {
	addKey, err := dns.NewRR("child.example. 3600 IN KEY 512 3 15 dGVzdA==")
	if err != nil {
		t.Fatal(err)
	}
	del := &dns.ANY{Hdr: dns.RR_Header{
		Name: "child.example.", Rrtype: dns.TypeKEY, Class: dns.ClassANY, Rdlength: 0,
	}}

	if _, hasDel, ok := bootstrapCeremony([]dns.RR{del, addKey}); !ok || !hasDel {
		t.Fatal("a well-formed ceremony (RDLENGTH=0) was rejected")
	}

	del.Hdr.Rdlength = 4 // not a delete-RRset record any more
	if _, _, ok := bootstrapCeremony([]dns.RR{del, addKey}); ok {
		t.Error("a class-ANY KEY record carrying RDATA was accepted as a DEL-ANY-KEY")
	}
}

// A key id is a 16-bit key tag, and an id outside 0-65535 is refused by every
// subcommand. Narrowed to 16 bits it named another key: "trust" of 65536+222
// trusted key 222.
func TestAKeyIdOutOfRangeIsRefused(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	addKnownChildKey(t, kdb, child, 222, keyRR, false)

	for _, sub := range []string{"add", "trust", "verify", "untrust", "validation-failed", "delete"} {
		resp, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
			Command: "child-sig0-mgmt", SubCommand: sub, Src: "child-update",
			Keyname: child, Keyid: 65536 + 222, KeyRR: keyRR, ValidationError: "gave up",
		})
		if err == nil || resp == nil || !resp.Error {
			t.Errorf("%s of key id %d: err %v, want it refused", sub, 65536+222, err)
		}
	}
	k, ok := trustStoreEntry(t, kdb, child, 222)
	if !ok || k.Trusted || k.ValidationFailed {
		t.Errorf("key 222 after requests for key id %d: held=%v trusted=%v failed=%v, want it untouched",
			65536+222, ok, k.Trusted, k.ValidationFailed)
	}
	var n int
	if err := kdb.QueryRow(`SELECT COUNT(*) FROM Sig0TrustStore WHERE keyid > 65535`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows with a key id above 65535: %d (%v), want none", n, err)
	}
}

// The DEL ANY KEY deletes each of the child's other rows by its own key id.
// A row whose id is outside 0-65535 (written before ids were checked) was
// deleted by its id narrowed to 16 bits, which is another row's or none.
func TestTheDelAnyKeyDeletesEachRowByItsOwnId(t *testing.T) {
	kdb := newTestKeyDB(t)
	child := "child.example."
	keyRR := validChildKeyRR(t)
	if _, err := kdb.Exec(`INSERT INTO Sig0TrustStore (zonename, keyid, trusted, source, keyrr) VALUES (?, ?, 1, 'child-update', ?)`,
		child, 65537, keyRR); err != nil {
		t.Fatal(err)
	}
	addKnownChildKey(t, kdb, child, 222, keyRR, true)

	cand := childKeyCandidate{child: child, keyid: 222, keyRR: keyRR}
	if promoted, err := kdb.promoteVerifiedChildKey(cand, sig0MethodAtApex); err != nil || !promoted {
		t.Fatalf("promoteVerifiedChildKey = %v, %v; want true, nil", promoted, err)
	}
	var n int
	if err := kdb.QueryRow(`SELECT COUNT(*) FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, child, 65537).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("the DEL ANY KEY left the row with key id 65537 in place")
	}
}

// A promotion that fails part way through the API is rolled back whole. The
// API commits its transaction unless Sig0TrustMgmt returns an error, and
// "trust" and "verify" reported a failure in the response alone: the key was
// left trusted with its DEL ANY KEY dropped, and the old key kept.
func TestAFailedPromotionThroughTheAPIIsRolledBack(t *testing.T) {
	for _, sub := range []string{"trust", "verify"} {
		t.Run(sub, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			child := "child.example."
			keyRR := validChildKeyRR(t)
			addChildKey(t, kdb, child, 111, keyRR, true, true)
			addKnownChildKey(t, kdb, child, 222, keyRR, true)
			// The deletion the DEL ANY KEY brings fails, after the promotion
			// has updated the key's row.
			if _, err := kdb.Exec(`CREATE TRIGGER refuse_delete BEFORE DELETE ON Sig0TrustStore
BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
				t.Fatal(err)
			}

			body, err := json.Marshal(TruststorePost{Command: "child-sig0-mgmt", SubCommand: sub, Keyname: child, Keyid: 222})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			kdb.APItruststoreWith(context.Background())(rec, httptest.NewRequest(http.MethodPost, "/truststore", bytes.NewReader(body)))
			var resp TruststoreResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response: %v", err)
			}
			if !resp.Error {
				t.Errorf("%s answered %q, want an error", sub, resp.Msg)
			}
			var trusted, replaces bool
			if err := kdb.QueryRow(`SELECT trusted, replaces_others FROM Sig0TrustStore WHERE zonename=? AND keyid=222`, child).
				Scan(&trusted, &replaces); err != nil {
				t.Fatal(err)
			}
			if trusted || !replaces {
				t.Errorf("key 222 after the failed %s: trusted=%v replaces_others=%v, want neither committed", sub, trusted, replaces)
			}
		})
	}
}
