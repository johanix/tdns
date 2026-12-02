package edns0

import (
	"testing"

	"github.com/miekg/dns"
)

// TestExtractFlagsAndEDNS0Options tests extraction of flags and EDNS0 options from a DNS message
func TestExtractFlagsAndEDNS0Options(t *testing.T) {
	t.Run("NoEDNS0", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.MsgHdr.RecursionDesired = true
		msg.MsgHdr.CheckingDisabled = false

		opts, err := ExtractFlagsAndEDNS0Options(msg)
		if err != nil {
			t.Fatalf("ExtractFlagsAndEDNS0Options() failed: %v", err)
		}
		if opts == nil {
			t.Fatal("ExtractFlagsAndEDNS0Options() returned nil")
		}
		if !opts.RD {
			t.Error("RD flag should be true")
		}
		if opts.CD {
			t.Error("CD flag should be false")
		}
		if opts.DO {
			t.Error("DO flag should be false (no EDNS0)")
		}
		if opts.UDPSize != dns.MinMsgSize {
			t.Errorf("UDPSize should be %d without EDNS0, got %d", dns.MinMsgSize, opts.UDPSize)
		}
	})

	t.Run("WithEDNS0DO", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(4096, true) // DO bit set

		opts, err := ExtractFlagsAndEDNS0Options(msg)
		if err != nil {
			t.Fatalf("ExtractFlagsAndEDNS0Options() failed: %v", err)
		}
		if opts == nil {
			t.Fatal("ExtractFlagsAndEDNS0Options() returned nil")
		}
		if !opts.DO {
			t.Error("DO flag should be true")
		}
		if opts.UDPSize != 4096 {
			t.Errorf("UDPSize should be 4096, got %d", opts.UDPSize)
		}
	})

	t.Run("WithEROption", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(4096, false)
		optRR := msg.IsEdns0()

		// Add ER option
		erOpt := &dns.EDNS0_LOCAL{
			Code: EDNS0_ER_OPTION_CODE,
			Data: []byte{3, 'e', 'r', 'p', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0},
		}
		optRR.Option = append(optRR.Option, erOpt)

		opts, err := ExtractFlagsAndEDNS0Options(msg)
		if err != nil {
			t.Fatalf("ExtractFlagsAndEDNS0Options() failed: %v", err)
		}
		if opts == nil {
			t.Fatal("ExtractFlagsAndEDNS0Options() returned nil")
		}
		if !opts.HasEROption {
			t.Error("HasEROption should be true")
		}
		if opts.ErAgentDomain != "erp.example.com." {
			t.Errorf("ErAgentDomain should be 'erp.example.com.', got %s", opts.ErAgentDomain)
		}
	})
}

func TestRequestUDPSize(t *testing.T) {
	t.Run("NoEDNS0", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		if got := RequestUDPSize(msg); got != dns.MinMsgSize {
			t.Errorf("RequestUDPSize() = %d, want %d", got, dns.MinMsgSize)
		}
	})

	t.Run("Advertised4096", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(4096, false)
		if got := RequestUDPSize(msg); got != 4096 {
			t.Errorf("RequestUDPSize() = %d, want 4096", got)
		}
	})

	t.Run("Below512Clamped", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(300, false)
		if got := RequestUDPSize(msg); got != dns.MinMsgSize {
			t.Errorf("RequestUDPSize() = %d, want %d", got, dns.MinMsgSize)
		}
	})
}

// TestBadVersResponse: a request with an EDNS version above 0 gets BADVERS
// in an OPT of version 0 (RFC 6891 §6.1.3); any other request gets nil, and
// is answered as usual.
func TestBadVersResponse(t *testing.T) {
	query := func(edns bool, version uint8, do bool) *dns.Msg {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeSOA)
		msg.Id = 4711
		msg.RecursionDesired = true
		if edns {
			msg.SetEdns0(1232, do)
			opt := msg.IsEdns0()
			opt.SetVersion(version)
			opt.Hdr.Ttl |= 0x0080 // a flag nothing defines
			opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: 100})
		}
		return msg
	}

	if m := BadVersResponse(nil, 4096); m != nil {
		t.Errorf("nil request: got %v, want nil", m)
	}
	if m := BadVersResponse(query(false, 0, false), 4096); m != nil {
		t.Errorf("no OPT: got %v, want nil", m)
	}
	if m := BadVersResponse(query(true, 0, true), 4096); m != nil {
		t.Errorf("version 0: got %v, want nil", m)
	}

	for _, do := range []bool{false, true} {
		for _, version := range []uint8{1, 255} {
			r := query(true, version, do)
			m := BadVersResponse(r, 4096)
			if m == nil {
				t.Fatalf("version %d DO %v: nil, want BADVERS", version, do)
			}
			// What a client reads: BADVERS is 16, so its upper bits are in
			// the OPT, and only a round trip shows they got there.
			b, err := m.Pack()
			if err != nil {
				t.Fatalf("version %d DO %v: does not pack: %v", version, do, err)
			}
			got := new(dns.Msg)
			if err := got.Unpack(b); err != nil {
				t.Fatalf("version %d DO %v: does not unpack: %v", version, do, err)
			}
			if got.Rcode != dns.RcodeBadVers || got.Id != 4711 || !got.Response || !got.RecursionDesired {
				t.Errorf("version %d DO %v: rcode %d id %d response %v rd %v, want BADVERS (16) to id 4711 with RD",
					version, do, got.Rcode, got.Id, got.Response, got.RecursionDesired)
			}
			if len(got.Question) != 1 || got.Question[0] != r.Question[0] {
				t.Errorf("version %d DO %v: question %v, want %v", version, do, got.Question, r.Question)
			}
			if len(got.Answer) != 0 || len(got.Ns) != 0 || len(got.Extra) != 1 {
				t.Errorf("version %d DO %v: %d/%d/%d records, want only the OPT",
					version, do, len(got.Answer), len(got.Ns), len(got.Extra))
			}
			opt := got.IsEdns0()
			if opt == nil {
				t.Fatalf("version %d DO %v: no OPT", version, do)
			}
			var wantFlags uint32
			if do {
				wantFlags = 1 << 15
			}
			if opt.Version() != 0 || opt.UDPSize() != 4096 || opt.Hdr.Ttl&0xFFFF != wantFlags || len(opt.Option) != 0 {
				t.Errorf("version %d DO %v: OPT version %d size %d flags %#04x options %v; want version 0, size 4096, flags %#04x, no options",
					version, do, opt.Version(), opt.UDPSize(), opt.Hdr.Ttl&0xFFFF, opt.Option, wantFlags)
			}
		}
	}
}

// TestCreateKeyStateOption tests creation of a KeyState EDNS0 option
func TestCreateKeyStateOption(t *testing.T) {
	keyID := uint16(12345)
	keyState := uint8(KeyStateTrusted)
	keyData := uint8(0)
	extraText := "test extra text"

	opt := CreateKeyStateOption(keyID, keyState, keyData, extraText)
	if opt == nil {
		t.Fatal("CreateKeyStateOption() returned nil")
	}
	if opt.Code != EDNS0_KEYSTATE_OPTION_CODE {
		t.Errorf("CreateKeyStateOption() returned wrong code: got %d, want %d", opt.Code, EDNS0_KEYSTATE_OPTION_CODE)
	}
	if len(opt.Data) < 4 {
		t.Fatalf("CreateKeyStateOption() returned data too short: got %d bytes, want at least 4", len(opt.Data))
	}

	// Verify keyID encoding (big-endian)
	expectedKeyID := (uint16(opt.Data[0]) << 8) | uint16(opt.Data[1])
	if expectedKeyID != keyID {
		t.Errorf("CreateKeyStateOption() encoded wrong keyID: got %d, want %d", expectedKeyID, keyID)
	}

	// Verify keyState
	if opt.Data[2] != byte(keyState) {
		t.Errorf("CreateKeyStateOption() encoded wrong keyState: got %d, want %d", opt.Data[2], keyState)
	}

	// Verify keyData
	if opt.Data[3] != byte(keyData) {
		t.Errorf("CreateKeyStateOption() encoded wrong keyData: got %d, want %d", opt.Data[3], keyData)
	}

	// Verify extraText
	if string(opt.Data[4:]) != extraText {
		t.Errorf("CreateKeyStateOption() encoded wrong extraText: got %s, want %s", string(opt.Data[4:]), extraText)
	}
}

// TestParseKeyStateOption tests parsing of a KeyState EDNS0 option
func TestParseKeyStateOption(t *testing.T) {
	t.Run("ValidOption", func(t *testing.T) {
		keyID := uint16(12345)
		keyState := uint8(KeyStateTrusted)
		keyData := uint8(42)
		extraText := "test extra text"

		opt := CreateKeyStateOption(keyID, keyState, keyData, extraText)
		parsed, err := ParseKeyStateOption(opt)
		if err != nil {
			t.Fatalf("ParseKeyStateOption() failed: %v", err)
		}
		if parsed == nil {
			t.Fatal("ParseKeyStateOption() returned nil")
		}
		if parsed.KeyID != keyID {
			t.Errorf("ParseKeyStateOption() returned wrong KeyID: got %d, want %d", parsed.KeyID, keyID)
		}
		if parsed.KeyState != keyState {
			t.Errorf("ParseKeyStateOption() returned wrong KeyState: got %d, want %d", parsed.KeyState, keyState)
		}
		if parsed.KeyData != keyData {
			t.Errorf("ParseKeyStateOption() returned wrong KeyData: got %d, want %d", parsed.KeyData, keyData)
		}
		if parsed.ExtraText != extraText {
			t.Errorf("ParseKeyStateOption() returned wrong ExtraText: got %s, want %s", parsed.ExtraText, extraText)
		}
	})

	t.Run("InvalidLength", func(t *testing.T) {
		opt := &dns.EDNS0_LOCAL{
			Code: EDNS0_KEYSTATE_OPTION_CODE,
			Data: []byte{1, 2, 3}, // Too short (need 4 minimum)
		}
		parsed, err := ParseKeyStateOption(opt)
		if err == nil {
			t.Error("ParseKeyStateOption() should fail on short data")
		}
		if parsed != nil {
			t.Error("ParseKeyStateOption() should return nil on error")
		}
	})

	t.Run("RoundTrip", func(t *testing.T) {
		testCases := []struct {
			keyID     uint16
			keyState  uint8
			keyData   uint8
			extraText string
		}{
			{12345, uint8(KeyStateTrusted), 0, "test"},
			{0, uint8(KeyStateUnknown), 1, ""},
			{65535, uint8(KeyStateInvalid), 255, "long extra text with spaces"},
		}

		for _, tc := range testCases {
			opt := CreateKeyStateOption(tc.keyID, tc.keyState, tc.keyData, tc.extraText)
			parsed, err := ParseKeyStateOption(opt)
			if err != nil {
				t.Fatalf("ParseKeyStateOption() failed for keyID=%d: %v", tc.keyID, err)
			}
			if parsed.KeyID != tc.keyID {
				t.Errorf("RoundTrip keyID mismatch: got %d, want %d", parsed.KeyID, tc.keyID)
			}
			if parsed.KeyState != tc.keyState {
				t.Errorf("RoundTrip keyState mismatch: got %d, want %d", parsed.KeyState, tc.keyState)
			}
			if parsed.KeyData != tc.keyData {
				t.Errorf("RoundTrip keyData mismatch: got %d, want %d", parsed.KeyData, tc.keyData)
			}
			if parsed.ExtraText != tc.extraText {
				t.Errorf("RoundTrip extraText mismatch: got %q, want %q", parsed.ExtraText, tc.extraText)
			}
		}
	})
}

// TestExtractKeyStateOption tests extraction of KeyState option from OPT RR
func TestExtractKeyStateOption(t *testing.T) {
	t.Run("Present", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(4096, false)
		optRR := msg.IsEdns0()

		keyStateOpt := CreateKeyStateOption(12345, uint8(KeyStateTrusted), 0, "test")
		optRR.Option = append(optRR.Option, keyStateOpt)

		extracted, found := ExtractKeyStateOption(optRR)
		if !found {
			t.Error("ExtractKeyStateOption() should find the option")
		}
		if extracted == nil {
			t.Fatal("ExtractKeyStateOption() returned nil")
		}
		if extracted.KeyID != 12345 {
			t.Errorf("ExtractKeyStateOption() returned wrong KeyID: got %d, want 12345", extracted.KeyID)
		}
	})

	t.Run("NotPresent", func(t *testing.T) {
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		msg.SetEdns0(4096, false)
		optRR := msg.IsEdns0()

		extracted, found := ExtractKeyStateOption(optRR)
		if found {
			t.Error("ExtractKeyStateOption() should not find the option")
		}
		if extracted != nil {
			t.Error("ExtractKeyStateOption() should return nil when not found")
		}
	})

	t.Run("NilOPT", func(t *testing.T) {
		extracted, found := ExtractKeyStateOption(nil)
		if found {
			t.Error("ExtractKeyStateOption() should not find option in nil OPT")
		}
		if extracted != nil {
			t.Error("ExtractKeyStateOption() should return nil for nil OPT")
		}
	})
}
