package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestRequiredApiRoleSub(t *testing.T) {
	const ks = "/api/v1/keystore"
	for _, tc := range []struct {
		route, cmd, sub string
		want            ApiRole
	}{
		{ks, "tsig-mgmt", "list", RoleReadWrite},
		{ks, "tsig-mgmt", "add", RoleReadWrite},
		{ks, "tsig-mgmt", "delete", RoleReadWrite},
		{ks, "tsig-mgmt", "export", RoleAdmin},
		{ks, "tsig-mgmt", "bulk-export", RoleAdmin},
		{ks, "tsig-mgmt", "import", RoleAdmin},
		{ks, "tsig-mgmt", "bulk-import", RoleAdmin},
		{ks, "tsig-mgmt", "generate", RoleAdmin},
		{ks, "tsig-mgmt", "purge", RoleAdmin},
		{ks, "tsig-mgmt", "setowner", RoleAdmin},
		{ks, "tsig-mgmt", "", RoleAdmin},
		{ks, "tsig-mgmt", unknownCommand, RoleAdmin},
		// Exact, as the handlers match: another case is the command's role.
		{ks, "TSIG-MGMT", "delete", RoleAdmin},
		{ks, "tsig-mgmt", "Delete", RoleAdmin},
		{ks, "tsig-mgmt", " delete", RoleAdmin},
		{ks, "sig0-mgmt", "list", RoleAdmin},
		{ks, "dnssec-mgmt", "delete", RoleAdmin},
		{ks, "", "", RoleAdmin},
		// Other routes ignore the subcommand.
		{"/api/v1/zone", "add", "delete", RoleReadWrite},
		{"/api/v1/config", "status", "list", RoleReadOnly},
		{"/api/v1/truststore", "tsig-mgmt", "list", RoleAdmin},
	} {
		if got := RequiredApiRoleSub(tc.route, tc.cmd, tc.sub); got != tc.want {
			t.Errorf("RequiredApiRoleSub(%q, %q, %q) = %s, want %s", tc.route, tc.cmd, tc.sub, got, tc.want)
		}
	}
}

// The subcommand is read as the handler reads it, and a body whose
// subcommand is not a string still yields its command.
func TestPeekCommandSubCommand(t *testing.T) {
	for _, tc := range []struct{ body, cmd, sub string }{
		{`{"Command":"tsig-mgmt","SubCommand":"delete"}`, "tsig-mgmt", "delete"},
		{`{"command":"tsig-mgmt","subcommand":"list"}`, "tsig-mgmt", "list"},
		// Last one wins on a repeated key, case-insensitively, as in the handler.
		{`{"command":"tsig-mgmt","subcommand":"list","SubCommand":"export"}`, "tsig-mgmt", "export"},
		{`{"command":"tsig-mgmt"}`, "tsig-mgmt", ""},
		{`{"command":"tsig-mgmt","subcommand":null}`, "tsig-mgmt", ""},
		{`{"command":"tsig-mgmt","subcommand":5}`, "tsig-mgmt", unknownCommand},
		{`{"command":"tsig-mgmt","subcommand":["delete"]}`, "tsig-mgmt", unknownCommand},
		{`{"command":"status","subcommand":{"x":1}}`, "status", unknownCommand},
		{`{"command":"tsig-mgmt","subcommand":"delete"}{}`, unknownCommand, unknownCommand},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/keystore", strings.NewReader(tc.body))
		cmd, sub, _ := peekCommand(r)
		if cmd != tc.cmd || sub != tc.sub {
			t.Errorf("peekCommand(%q) = %q, %q, want %q, %q", tc.body, cmd, sub, tc.cmd, tc.sub)
		}
	}
}

// Over TCP a read-write certificate reaches tsig-mgmt list, add and delete
// on the keystore, and nothing else there; read-only reaches none of it; the
// local socket reaches all of it.
func TestKeystoreTsigRolesOverTCP(t *testing.T) {
	certs, pins := clientCerts(t, "anna", "bob")
	access := "clients:\n" +
		"  - {name: anna, pin: " + pins["anna"] + ", role: read-only}\n" +
		"  - {name: bob, pin: " + pins["bob"] + ", role: read-write}\n"
	e := newAuthEnv(t, access, certs)
	// SetupSimpleAPIRouter has no keystore; an echo stands in for it. The
	// check is the middleware's, on the root router.
	e.rtr.HandleFunc("/api/v1/keystore", func(w http.ResponseWriter, r *http.Request) {
		id, _ := ApiIdentityFrom(r.Context())
		w.Write([]byte("reached as " + id.Describe()))
	}).Methods("POST")

	body := func(cmd, sub string) string {
		b, _ := json.Marshal(map[string]string{"Command": cmd, "SubCommand": sub})
		return string(b)
	}
	for _, sub := range []string{"list", "add", "delete"} {
		if st, got := e.call(t, "/api/v1/keystore", "bob", body("tsig-mgmt", sub)); st != 200 || !strings.Contains(got, "bob (read-write)") {
			t.Errorf("read-write tsig-mgmt %s: %d %q, want 200", sub, st, got)
		}
		if st, got := e.call(t, "/api/v1/keystore", "anna", body("tsig-mgmt", sub)); st != 403 || !strings.Contains(got, "tsig-mgmt "+sub+" needs read-write") {
			t.Errorf("read-only tsig-mgmt %s: %d %q, want 403 needs read-write", sub, st, got)
		}
	}
	for _, sub := range []string{"export", "bulk-export", "import", "bulk-import", "generate", "purge", "setowner", "Delete"} {
		st, got := e.call(t, "/api/v1/keystore", "bob", body("tsig-mgmt", sub))
		if st != 403 || !strings.Contains(got, "tsig-mgmt "+sub+" needs admin") {
			t.Errorf("read-write tsig-mgmt %s: %d %q, want 403 needs admin", sub, st, got)
		}
		if st, got := e.callSocket(t, "/api/v1/keystore", body("tsig-mgmt", sub)); st != 200 || !strings.Contains(got, "(admin)") {
			t.Errorf("socket tsig-mgmt %s: %d %q, want 200 as admin", sub, st, got)
		}
	}
	for _, b := range []string{
		body("sig0-mgmt", "list"),
		body("dnssec-mgmt", "delete"),
		body("TSIG-MGMT", "delete"),
		`{"Command":"tsig-mgmt","SubCommand":5}`,
		`{"Command":"tsig-mgmt"}`,
	} {
		if st, got := e.call(t, "/api/v1/keystore", "bob", b); st != 403 || !strings.Contains(got, "local admin socket") {
			t.Errorf("read-write %s: %d %q, want 403 needs admin", b, st, got)
		}
	}
}

// add --force overwrites a key's secret under every zone that uses it, so it
// needs admin even though add itself is read-write.
func TestKeystoreTsigAddForceNeedsAdmin(t *testing.T) {
	kdb := newTestKeyDB(t)
	handler := kdb.APIkeystore(&Config{})
	post := func(id *ApiIdentity, name, secret string, force bool) (int, KeystoreResponse) {
		t.Helper()
		b, err := json.Marshal(KeystorePost{
			Command: "tsig-mgmt", SubCommand: "add",
			TsigKeyname: name, TsigAlgorithm: "hmac-sha256", TsigSecret: secret, Force: force,
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/keystore", bytes.NewReader(b))
		if id != nil {
			r = r.WithContext(context.WithValue(r.Context(), apiIdentityKey{}, *id))
		}
		w := httptest.NewRecorder()
		handler(w, r)
		var kr KeystoreResponse
		if err := json.NewDecoder(w.Result().Body).Decode(&kr); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return w.Code, kr
	}
	secretOf := func(name string) string {
		t.Helper()
		row, err := getTsigKeystoreByName(kdb, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return row.Secret
	}
	admin := &ApiIdentity{Name: "local", Role: RoleAdmin, Via: "local socket"}
	bob := &ApiIdentity{Name: "bob", Role: RoleReadWrite, Via: "certificate"}
	const a, b, c = "c2VjcmV0LWEtMDEyMzQ1Njc4OQ==", "c2VjcmV0LWItMDEyMzQ1Njc4OQ==", "c2VjcmV0LWMtMDEyMzQ1Njc4OQ=="

	if st, kr := post(bob, "k1.example.", a, false); st != 200 || kr.Error {
		t.Fatalf("read-write add of a new key: %d %q", st, kr.ErrorMsg)
	}
	if st, kr := post(bob, "k1.example.", b, true); st != 403 || !strings.Contains(kr.ErrorMsg, "needs admin") {
		t.Errorf("read-write add --force: %d %q, want 403 needs admin", st, kr.ErrorMsg)
	}
	if st, kr := post(nil, "k1.example.", b, true); st != 403 {
		t.Errorf("add --force with no identity: %d %q, want 403", st, kr.ErrorMsg)
	}
	if got := secretOf("k1.example."); got != a {
		t.Fatalf("a refused overwrite changed the secret to %q", got)
	}
	// Without --force the overwrite is refused by TsigKeyMgmt, as before.
	if _, kr := post(bob, "k1.example.", c, false); !kr.Error || !strings.Contains(kr.ErrorMsg, "already exists") {
		t.Errorf("read-write add of a different secret: %+v, want already exists", kr)
	}
	if st, kr := post(admin, "k1.example.", b, true); st != 200 || kr.Error {
		t.Fatalf("admin add --force: %d %q", st, kr.ErrorMsg)
	}
	if got := secretOf("k1.example."); got != b {
		t.Errorf("admin add --force left the secret at %q, want %q", got, b)
	}
}

// A read-write caller cannot name the owner of a key it adds: the key is the
// caller's. Naming one stays admin.
func TestKeystoreTsigAddOwnerNeedsAdmin(t *testing.T) {
	kdb := newTestKeyDB(t)
	handler := kdb.APIkeystore(&Config{})
	post := func(id ApiIdentity, name, owner string, force bool) (int, KeystoreResponse) {
		t.Helper()
		b, err := json.Marshal(KeystorePost{
			Command: "tsig-mgmt", SubCommand: "add", Owner: owner, Force: force,
			TsigKeyname: name, TsigAlgorithm: "hmac-sha256", TsigSecret: "c2VjcmV0LW8tMDEyMzQ1Njc4OQ==",
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/keystore", bytes.NewReader(b))
		r = r.WithContext(context.WithValue(r.Context(), apiIdentityKey{}, id))
		w := httptest.NewRecorder()
		handler(w, r)
		var kr KeystoreResponse
		if err := json.NewDecoder(w.Result().Body).Decode(&kr); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return w.Code, kr
	}
	bob := ApiIdentity{Name: "bob", Role: RoleReadWrite, Via: "certificate"}
	admin := ApiIdentity{Name: "local", Role: RoleAdmin, Via: "local socket"}

	if st, kr := post(bob, "o1.example.", "someone-else", false); st != 403 || !strings.Contains(kr.ErrorMsg, "--owner") {
		t.Errorf("read-write add naming an owner: %d %q, want 403 naming --owner", st, kr.ErrorMsg)
	}
	if _, err := getTsigKeystoreByName(kdb, "o1.example."); err == nil {
		t.Error("a refused add stored the key")
	}
	// Both at once: the refusal names both.
	if st, kr := post(bob, "o4.example.", "someone-else", true); st != 403 ||
		!strings.Contains(kr.ErrorMsg, "--force") || !strings.Contains(kr.ErrorMsg, "--owner") ||
		!strings.Contains(kr.ErrorMsg, "need admin") {
		t.Errorf("read-write add with --force and --owner: %d %q, want 403 naming both", st, kr.ErrorMsg)
	}
	if st, kr := post(bob, "o2.example.", "", false); st != 200 || kr.Error {
		t.Fatalf("read-write add with no owner: %d %q", st, kr.ErrorMsg)
	}
	if st, kr := post(admin, "o3.example.", "someone-else", false); st != 200 || kr.Error {
		t.Fatalf("admin add naming an owner: %d %q", st, kr.ErrorMsg)
	}
	if row, err := getTsigKeystoreByName(kdb, "o3.example."); err != nil || row.Owner != "someone-else" {
		t.Errorf("admin add naming an owner: %+v %v, want owner someone-else", row, err)
	}
}

// A read-write client deletes only TSIG keys it owns: the ones it added
// (owner cert:<its name>) and ones handed to it with setowner. Not another
// client's, not an operator's ("api"). Admin deletes any of them.
func TestKeystoreTsigDeleteOwnKeysOnly(t *testing.T) {
	kdb := newTestKeyDB(t)
	handler := kdb.APIkeystore(&Config{})
	call := func(id *ApiIdentity, kp KeystorePost) (int, KeystoreResponse) {
		t.Helper()
		b, err := json.Marshal(kp)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/keystore", bytes.NewReader(b))
		if id != nil {
			r = r.WithContext(context.WithValue(r.Context(), apiIdentityKey{}, *id))
		}
		w := httptest.NewRecorder()
		handler(w, r)
		var kr KeystoreResponse
		if err := json.NewDecoder(w.Result().Body).Decode(&kr); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return w.Code, kr
	}
	add := func(id *ApiIdentity, name string) {
		t.Helper()
		st, kr := call(id, KeystorePost{Command: "tsig-mgmt", SubCommand: "add",
			TsigKeyname: name, TsigAlgorithm: "hmac-sha256", TsigSecret: "c2VjcmV0LWQtMDEyMzQ1Njc4OQ=="})
		if st != 200 || kr.Error {
			t.Fatalf("add %s: %d %q", name, st, kr.ErrorMsg)
		}
	}
	del := func(id *ApiIdentity, name string) (int, KeystoreResponse) {
		t.Helper()
		return call(id, KeystorePost{Command: "tsig-mgmt", SubCommand: "delete", TsigKeyname: name})
	}
	present := func(name string) bool {
		_, err := getTsigKeystoreByName(kdb, name)
		return err == nil
	}
	bob := &ApiIdentity{Name: "bob", Role: RoleReadWrite, Via: ApiViaCertificate}
	alice := &ApiIdentity{Name: "alice", Role: RoleReadWrite, Via: ApiViaCertificate}
	admin := &ApiIdentity{Name: "local", Role: RoleAdmin, Via: "local socket"}

	add(bob, "bob1.example.")
	add(alice, "alice1.example.")
	add(admin, "op1.example.")
	if row, err := getTsigKeystoreByName(kdb, "bob1.example."); err != nil || row.Owner != "cert:bob" {
		t.Fatalf("bob's key: %+v %v, want owner cert:bob", row, err)
	}

	// Someone else's key: refused, and still there.
	for _, tc := range []struct {
		id   *ApiIdentity
		who  string
		name string
	}{
		{bob, "bob", "alice1.example."},
		{bob, "bob", "op1.example."},
		{alice, "alice", "bob1.example."},
		{nil, "no identity", "bob1.example."},
	} {
		st, kr := del(tc.id, tc.name)
		if st != 403 || !strings.Contains(kr.ErrorMsg, "only its own keys") {
			t.Errorf("%s deletes %s: %d %q, want 403 only its own keys", tc.who, tc.name, st, kr.ErrorMsg)
		}
		if !present(tc.name) {
			t.Errorf("%s's refused delete removed %s", tc.who, tc.name)
		}
	}

	// Its own key: deleted.
	if st, kr := del(bob, "bob1.example."); st != 200 || kr.Error {
		t.Errorf("bob deletes his own key: %d %q", st, kr.ErrorMsg)
	}
	if present("bob1.example.") {
		t.Error("bob's own key is still there after his delete")
	}

	// A key handed over with setowner is the new owner's to delete.
	if st, kr := call(admin, KeystorePost{Command: "tsig-mgmt", SubCommand: "setowner",
		TsigKeyname: "op1.example.", Owner: "cert:bob"}); st != 200 || kr.Error {
		t.Fatalf("setowner: %d %q", st, kr.ErrorMsg)
	}
	if st, kr := del(bob, "op1.example."); st != 200 || kr.Error {
		t.Errorf("bob deletes a key handed to him: %d %q", st, kr.ErrorMsg)
	}

	// A key that is not there: TsigKeyMgmt says so, as before.
	if st, kr := del(bob, "none.example."); !kr.Error || !strings.Contains(kr.ErrorMsg, "not found") {
		t.Errorf("bob deletes a missing key: %d %q, want not found", st, kr.ErrorMsg)
	}

	// Admin deletes anyone's.
	if st, kr := del(admin, "alice1.example."); st != 200 || kr.Error {
		t.Errorf("admin deletes alice's key: %d %q", st, kr.ErrorMsg)
	}
}

// A failed owner lookup is an error, not a refusal and not a yes.
func TestTsigDeleteRefusalLookupError(t *testing.T) {
	kdb := newTestKeyDB(t)
	tx, err := kdb.Begin("TestTsigDeleteRefusalLookupError")
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DROP TABLE TsigKeystore"); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), apiIdentityKey{},
		ApiIdentity{Name: "bob", Role: RoleReadWrite, Via: ApiViaCertificate})
	refusal, lerr := tsigDeleteRefusal(ctx, tx, KeystorePost{Command: "tsig-mgmt", SubCommand: "delete", TsigKeyname: "k.example."})
	if refusal != nil || lerr == nil || !strings.Contains(lerr.Error(), "looking up its owner") {
		t.Errorf("lookup on a missing table: refusal %v, err %v; want no refusal and a lookup error", refusal, lerr)
	}
}

// Every subcommand apiSubCommandRoles names must still be a case of the
// handler it reaches, and its route and command must be in apiRouteRoles.
func TestApiSubCommandRolesMatchTheHandlers(t *testing.T) {
	// command -> the function that switches on its subcommand.
	handlers := map[string]map[string]string{
		"/api/v1/keystore": {"tsig-mgmt": "TsigKeyMgmt"},
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok {
					funcs[fd.Name.Name] = fd
				}
			}
		}
	}
	for route, cmds := range apiSubCommandRoles {
		if _, ok := apiRouteRoles[route]; !ok {
			t.Errorf("apiSubCommandRoles has %s, which apiRouteRoles does not", route)
		}
		for cmd, subs := range cmds {
			fn := handlers[route][cmd]
			fd := funcs[fn]
			if fd == nil {
				t.Errorf("%s %s: no handler known (add it to this test)", route, cmd)
				continue
			}
			known := subCommandsOf(fd)
			for sub := range subs {
				if !known[sub] {
					t.Errorf("%s %s: apiSubCommandRoles lists %q, which %s does not have", route, cmd, sub, fn)
				}
			}
		}
	}
}

// subCommandsOf collects the string cases of every switch in fd whose tag
// reads a field named SubCommand, exactly as written.
func subCommandsOf(fd *ast.FuncDecl) map[string]bool {
	seen := map[string]bool{}
	ast.Inspect(fd, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil {
			return true
		}
		if sel, ok := sw.Tag.(*ast.SelectorExpr); !ok || sel.Sel.Name != "SubCommand" {
			return true
		}
		for _, st := range sw.Body.List {
			cc, ok := st.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, e := range cc.List {
				if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					seen[s] = true
				}
			}
		}
		return true
	})
	return seen
}
