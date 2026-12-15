/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"testing"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The KeyState EDNS(0) option is not answered
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03: a child learns what the
// parent holds its key as from the answer to a null UPDATE). A query that
// carries the option is answered as the same query without it: no option in
// the answer, no signature by the UPDATE Receiver, the same rcode.

// agentApp is authApp for a tdns-agent.
func agentApp(t *testing.T) {
	t.Helper()
	prevApp, prevKdb := Globals.App.Type, Conf.Internal.KeyDB
	t.Cleanup(func() { Globals.App.Type, Conf.Internal.KeyDB = prevApp, prevKdb })
	Globals.App.Type = AppTypeAgent
	Conf.Internal.KeyDB = newTestKeyDB(t)
}

// askKeyState sends what a child of draft -02 sent: a KEY query for the
// child's name carrying a KeyState inquiry option.
func askKeyState(t *testing.T, child string, keyid uint16) *dns.Msg {
	return askKeyStateFor(t, child, dns.TypeKEY, keyid)
}

func askKeyStateFor(t *testing.T, child string, qtype uint16, keyid uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(child, qtype)
	edns0.AttachKeyStateToResponse(req, &edns0.KeyStateOption{KeyID: keyid, KeyState: edns0.KeyStateInquiryKey})
	return askMsg(t, req)
}

// keyStateReceiver gives the server an UPDATE Receiver for its childsync
// zones, named updates.<zone>, with an active SIG(0) key for parent's
// receiver, and returns the receiver's name and its KEY.
func keyStateReceiver(t *testing.T, kdb *KeyDB, parent string) (string, *dns.KEY) {
	t.Helper()
	prevCS, prevPS := *ChildSyncConfig(), *ParentSyncConfig()
	t.Cleanup(func() { _ = SetDelegationSyncConfig(prevCS, prevPS) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{
			DsyncDnsSchemeConf: DsyncDnsSchemeConf{
				Types:     []string{"ANY"},
				Port:      53,
				Target:    "updates.{ZONENAME}",
				Addresses: []string{"192.0.2.1"},
			},
		},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	receiver := DsyncUpdateTargetName(parent)
	return receiver, genProxySig0Key(t, kdb, receiver)
}

// wantNoKeyStateAnswer checks that resp carries neither the KeyState option
// nor a SIG(0), and has the rcode of the same query without the option.
func wantNoKeyStateAnswer(t *testing.T, what string, resp *dns.Msg, plain *dns.Msg) {
	t.Helper()
	if _, found := edns0.ExtractKeyStateOption(resp.IsEdns0()); found {
		t.Errorf("%s: the answer carries a KeyState option", what)
	}
	if responseSig0(resp) != nil {
		t.Errorf("%s: the answer is SIG(0)-signed, as a KeyState answer was", what)
	}
	if resp.Rcode != plain.Rcode {
		t.Errorf("%s: answered %s, and %s without the option", what,
			dns.RcodeToString[resp.Rcode], dns.RcodeToString[plain.Rcode])
	}
}

// A tdns-agent answers no ordinary query, and a KeyState inquiry is one now:
// the carve-out that let it through to the referral is gone with the option.
func TestAnAgentRefusesAKeyStateInquiry(t *testing.T) {
	agentApp(t)
	kdb := Conf.Internal.KeyDB
	parent := adoptParent(t, kdb)
	keyStateReceiver(t, kdb, parent.ZoneName)

	resp := askKeyState(t, "alpha.parent.example.", 4242)
	if resp.Rcode != dns.RcodeRefused {
		t.Errorf("the agent answered a KeyState inquiry %s, want REFUSED as for any query", dns.RcodeToString[resp.Rcode])
	}
	wantNoKeyStateAnswer(t, "agent", resp, ask(t, "alpha.parent.example.", dns.TypeKEY))
}

const keyStateChildZone = `alpha.parent.example.	3600	IN	SOA	ns.alpha.parent.example. hostmaster.alpha.parent.example. 1 7200 1800 604800 7200
alpha.parent.example.	3600	IN	NS	ns.alpha.parent.example.
ns.alpha.parent.example.	3600	IN	A	192.0.2.51
`

// A childsync parent with a receiver key answers a KeyState inquiry as the
// KEY query it is: a referral for the child, with no KeyState option and no
// signature, also when it hosts the child zone too.
func TestAKeyStateInquiryGetsAnOrdinaryAnswer(t *testing.T) {
	authApp(t)
	kdb := Conf.Internal.KeyDB
	parent := adoptParent(t, kdb)
	keyStateReceiver(t, kdb, parent.ZoneName)

	resp := askKeyState(t, "alpha.parent.example.", 4242)
	wantNoKeyStateAnswer(t, "parent", resp, ask(t, "alpha.parent.example.", dns.TypeKEY))

	registerZones(t, testZone(t, "alpha.parent.example.", keyStateChildZone))
	resp = askKeyState(t, "alpha.parent.example.", 4242)
	wantNoKeyStateAnswer(t, "parent and child", resp, ask(t, "alpha.parent.example.", dns.TypeKEY))
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("the child zone answered its own KEY query %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
}

// The inquiry over TCP against the real handler, read off the socket: the
// bytes carry no KeyState option either.
func TestAKeyStateInquiryOverTCPGetsNoOption(t *testing.T) {
	authApp(t)
	kdb := Conf.Internal.KeyDB
	parent := adoptParent(t, kdb)
	keyStateReceiver(t, kdb, parent.ZoneName)

	addr := startTCPResponder(t, func(w dns.ResponseWriter, r *dns.Msg) {
		msgo, err := edns0.ExtractFlagsAndEDNS0Options(r)
		if err != nil {
			t.Errorf("ExtractFlagsAndEDNS0Options: %v", err)
			return
		}
		if err := DefaultQueryHandler(context.Background(), &DnsQueryRequest{
			ResponseWriter: w,
			Msg:            r,
			Qname:          r.Question[0].Name,
			Qtype:          r.Question[0].Qtype,
			Options:        msgo,
		}); err != nil {
			t.Errorf("DefaultQueryHandler: %v", err)
		}
	})

	req := new(dns.Msg)
	req.SetQuestion("alpha.parent.example.", dns.TypeKEY)
	edns0.AttachKeyStateToResponse(req, &edns0.KeyStateOption{KeyID: 4242, KeyState: edns0.KeyStateInquiryKey})
	resp, _, err := (&dns.Client{Net: "tcp"}).Exchange(req, addr)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if _, found := edns0.ExtractKeyStateOption(resp.IsEdns0()); found {
		t.Error("the answer on the wire carries a KeyState option")
	}
	if responseSig0(resp) != nil {
		t.Error("the answer on the wire is SIG(0)-signed")
	}
}
