/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"fmt"
	"os"
	"strings"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"

	dnsalgpkcs8 "github.com/johanix/dnssec-algorithms/pkcs8"
)

// StripKeyFileComments removes lines that are empty or start with '#' (after trim),
// so JWK/key files with comment headers (e.g. KDC/KRS-style) parse as valid JSON.
// Preserves line breaks and indentation of kept lines.
func StripKeyFileComments(data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	var out []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
		}
	}
	return []byte(strings.Join(out, "\n"))
}

// canonicalKeyRR parses one DNSKEY or KEY record out of the text of a .key file
// and returns it in canonical presentation form, discarding everything else in
// the file.
//
// BIND's dnssec-keygen writes four ";" comment lines above the record; tdns's
// own exports write none. dns.NewRR skips comments, so keeping a .key file
// verbatim was never a parse error -- it just meant that whatever consumed the
// text kept the comment header along with the record. Where that text is stored
// rather than re-parsed, as in the keystore's keyrr column, the comment is what
// surfaces later.
func canonicalKeyRR(s string) (string, error) {
	rr, err := parseKeyRR(s)
	if err != nil {
		return "", err
	}
	switch rr.(type) {
	case *dns.DNSKEY, *dns.KEY:
		return rr.String(), nil
	default:
		return "", fmt.Errorf("expected a DNSKEY or KEY record, got %s",
			dns.TypeToString[rr.Header().Rrtype])
	}
}

// canonicalSig0KeyRR is canonicalKeyRR narrowed to KEY, for the SIG(0)
// truststore.
//
// That table is read back with a *dns.KEY type assertion (LoadSig0ChildKeys),
// and anything else is SILENTLY skipped -- no error, no log. So a DNSKEY written
// there is accepted at write time and then simply absent from the runtime
// truststore cache, which is a much harder thing to notice than a refusal.
func canonicalSig0KeyRR(s string) (string, error) {
	rr, err := parseKeyRR(s)
	if err != nil {
		return "", err
	}
	key, isKey := rr.(*dns.KEY)
	if !isKey {
		return "", fmt.Errorf("expected a KEY record, got %s",
			dns.TypeToString[rr.Header().Rrtype])
	}
	return key.String(), nil
}

// parseKeyRR pulls the single record out of key-file text, rejecting input that
// holds none.
func parseKeyRR(s string) (dns.RR, error) {
	rr, err := dns.NewRR(s)
	if err != nil {
		return nil, fmt.Errorf("unparsable public key RR: %v", err)
	}
	// NewRR reports no error for input that holds no record at all -- an empty
	// file, or one that is nothing but comments.
	if rr == nil {
		return nil, fmt.Errorf("no DNSKEY or KEY record found")
	}
	return rr, nil
}

type BindPrivateKey struct {
	Private_Key_Format string `yaml:"Private-key-format"`
	Algorithm          string `yaml:"Algorithm"`
	PrivateKey         string `yaml:"PrivateKey"`
}

func ReadPrivateKey(filename string) (*PrivateKeyCache, error) {

	if filename == "" {
		return nil, fmt.Errorf("error: filename of SIG(0) or DNSSEC key not specified")
	}

	var basename, pubfile, privfile string

	if strings.HasSuffix(filename, ".key") {
		basename = strings.TrimSuffix(filename, ".key")
		pubfile = filename
		privfile = basename + ".private"
	} else if strings.HasSuffix(filename, ".private") {
		basename = strings.TrimSuffix(filename, ".private")
		privfile = filename
		pubfile = basename + ".key"
	} else {
		return nil, fmt.Errorf("error: filename %s does not end in either .key or .private", filename)
	}

	_, err := os.Stat(pubfile)
	if err != nil {
		return nil, fmt.Errorf("error opening public key file '%s': %v", pubfile, err)
	}
	pubkeybytes, err := os.ReadFile(pubfile)
	if err != nil {
		return nil, fmt.Errorf("error reading public key file '%s': %v", pubfile, err)
	}
	pubkey := string(pubkeybytes)
	_, err = dns.NewRR(pubkey)
	if err != nil {
		return nil, fmt.Errorf("error reading public key '%s': %v", pubkey, err)
	}

	_, err = os.Stat(privfile)
	if err != nil {
		return nil, fmt.Errorf("error opening private key file '%s': %v", privfile, err)
	}
	privkeybytes, err := os.ReadFile(privfile)
	if err != nil {
		return nil, fmt.Errorf("error reading private key file '%s': %v", privfile, err)
	}
	privkey := string(privkeybytes)

	pkc, err := PrepareKeyCache(privkey, pubkey)
	if err != nil {
		return nil, fmt.Errorf("error preparing key cache: %v", err)
	}
	return pkc, nil

	// var pkc PrivateKeyCache

	//	switch rr.(type) {
	//	case *dns.DNSKEY:
	//		rrk := rr.(*dns.DNSKEY)
	//		pkc.K, err = rrk.ReadPrivateKey(file, "/allan/tar/kakan")
	//		if err != nil {
	//			return nil, fmt.Errorf("error reading private key file '%s': %v", filename, err)
	//		}
	//		pkc.KeyType = dns.TypeDNSKEY
	//		pkc.Algorithm = rrk.Algorithm
	//		pkc.KeyId = rrk.KeyTag()
	//		pkc.DnskeyRR = *rrk
	//		pkc.PrivateKey = rrk.PrivateKeyString(pkc.K)

	//	case *dns.KEY:
	//		rrk := rr.(*dns.KEY)
	//		pkc.K, err = rrk.ReadPrivateKey(file, "/allan/tar/kakan")
	//		if err != nil {
	//			return nil, fmt.Errorf("error reading private key file '%s': %v", filename, err)
	//		}
	//		pkc.KeyType = dns.TypeKEY
	//		pkc.Algorithm = rrk.Algorithm
	//		pkc.KeyId = rrk.KeyTag()
	//		pkc.KeyRR = *rrk
	//		pkc.PrivateKey = rrk.PrivateKeyString(pkc.K)

	//	default:
	//		return nil, fmt.Errorf("error: rr is of type %v", "foo")
	//	}

	//	var bpk BindPrivateKey
	//	err = yaml.Unmarshal([]byte(pkc.PrivateKey), &bpk)
	//	if err != nil {
	//		return nil, fmt.Errorf("error from yaml.Unmarshal(): %v", err)
	//	}

	//	log.Printf("ReadPrivateKey: pkc.PrivateKey: %s", pkc.PrivateKey)
	//	log.Printf("ReadPrivateKey: bpk.PrivateKey: %s", bpk.PrivateKey)
	//	pkc.PrivateKey = bpk.PrivateKey

	//	switch pkc.Algorithm {
	//	case dns.RSASHA256, dns.RSASHA512:
	//		pkc.CS = pkc.K.(*rsa.PrivateKey)
	//	case dns.ED25519:
	//		pkc.CS = pkc.K.(ed25519.PrivateKey)
	//	case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384:
	//		pkc.CS = pkc.K.(*ecdsa.PrivateKey)
	//	default:
	//		return nil, fmt.Errorf("error: no support for algorithm %s yet", dns.AlgorithmToString[pkc.Algorithm])
	//	}

	// return &pkc, err
}

func ReadPubKey(filename string) (dns.RR, uint16, uint8, error) {

	if filename == "" {
		return nil, 0, 0, fmt.Errorf("error: filename of key not specified")
	}

	var pubfile string

	if strings.HasSuffix(filename, ".key") {
		pubfile = filename
	} else {
		return nil, 0, 0, fmt.Errorf("error: filename %s for a public key must end in '.key'", filename)
	}

	pubkeybytes, err := os.ReadFile(pubfile)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("error reading public key file %s: %v", pubfile, err)
	}
	pubkey := string(pubkeybytes)

	rr, err := dns.NewRR(pubkey)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("error parsing public key '%s': %v", pubkey, err)
	}

	var ktype uint16
	var alg uint8

	switch rr := rr.(type) {
	case *dns.DNSKEY:
		ktype = dns.TypeDNSKEY
		alg = rr.Algorithm
		// fmt.Printf("PubKey is a %s\n", dns.AlgorithmToString[rrk.Algorithm])

	case *dns.KEY:
		ktype = dns.TypeKEY
		alg = rr.Algorithm
		// fmt.Printf("PubKey is a %s\n", dns.AlgorithmToString[rrk.Algorithm])

	default:
		return nil, 0, 0, fmt.Errorf("error: rr is of type %v", "foo")
	}

	return rr, ktype, alg, err
}

func PrivKeyToBindFormat(privkey, algorithm string) (string, error) {
	alg, algexist := dns.StringToAlgorithm[strings.ToUpper(algorithm)]
	if !algexist {
		return "", fmt.Errorf("error: algorithm %s is unknown", algorithm)
	}
	foo := fmt.Sprintf(
		`Private-key-format: v1.3
Algorithm: %d (%s)
PrivateKey: %s`,
		alg, algorithm, privkey)
	return foo, nil
}

// Note that the private key must be in the "BIND Private-key-format 1.3" format while
// the pubkey is in a string representation of either a DNS KEY RR or a DNSKEY RR.
// This function is extremely similar to the latter part of ReadPrivateKey() above, the
// difference being that here we read the private key from a string, whereas in the
// PrepareKeyCache creates a PrivateKeyCache from a private-key string and a public-key RR string.
// It parses the public-key RR to determine key type, algorithm, and key tag, parses the private-key
// material from the provided privkey string (accepts either PKCS#8 PEM format or BIND Private-key-format
// YAML with a `PrivateKey` field), and populates the returned cache with the parsed crypto.PrivateKey (K),
// a concrete key select (CS) of the appropriate type, the RD type (KEY/DNSKEY), Algorithm, KeyId,
// and the corresponding DNS RR (DnskeyRR or KeyRR).
//
// The function returns an error if the public-key RR cannot be parsed, if the private key cannot be
// created from the provided strings, if the privkey YAML cannot be unmarshaled, or if the algorithm
// PrepareKeyCache creates a PrivateKeyCache from a private-key string (BIND YAML format)
// and a public-key DNS RR string.
//
// PrepareKeyCache parses the public-key RR and the private-key (expected in BIND
// private-key-format YAML), validates supported RR types (DNSKEY or KEY) and
// supported DNSSEC algorithms, and populates the returned PrivateKeyCache with
// key metadata, the parsed private key, and a concrete crypto key value usable
// for signing. It returns an error if parsing fails or the RR type/algorithm is
// not supported.

func PrepareKeyCache(privkey, pubkey string) (*PrivateKeyCache, error) {
	// log.Printf("PrepareKeyCache: privkey:\n%s\npubkey: %s", privkey, pubkey)
	rr, err := dns.NewRR(pubkey)
	if err != nil {
		return nil, fmt.Errorf("error reading public key '%s': %v", pubkey, err)
	}

	var pkc PrivateKeyCache
	var privKeyBase64 string // For storing the base64 private key material

	// Check if privkey is in PEM format
	if IsPEMFormat(privkey) {
		// PEM format: parse directly to crypto.PrivateKey
		pkc.K, err = PEMToPrivateKey(privkey)
		if err != nil {
			return nil, fmt.Errorf("error parsing PEM private key: %v", err)
		}

		// Convert to BIND format for the PrivateKey field (for backward compatibility)
		switch rr := rr.(type) {
		case *dns.DNSKEY:
			bindFormat := rr.PrivateKeyString(pkc.K)
			// Extract the base64 part from BIND format
			var bpk BindPrivateKey
			err = yaml.Unmarshal([]byte(bindFormat), &bpk)
			if err != nil {
				return nil, fmt.Errorf("error converting PEM to BIND format: %v", err)
			}
			privKeyBase64 = bpk.PrivateKey
			pkc.KeyType = dns.TypeDNSKEY
			pkc.Algorithm = rr.Algorithm
			pkc.KeyId = rr.KeyTag()
			pkc.DnskeyRR = *rr

		case *dns.KEY:
			bindFormat := rr.PrivateKeyString(pkc.K)
			// Extract the base64 part from BIND format
			var bpk BindPrivateKey
			err = yaml.Unmarshal([]byte(bindFormat), &bpk)
			if err != nil {
				return nil, fmt.Errorf("error converting PEM to BIND format: %v", err)
			}
			privKeyBase64 = bpk.PrivateKey
			pkc.KeyType = dns.TypeKEY
			pkc.Algorithm = rr.Algorithm
			pkc.KeyId = rr.KeyTag()
			pkc.KeyRR = *rr

		default:
			return nil, fmt.Errorf("rr is of type %T", rr)
		}
	} else if block, _ := pem.Decode([]byte(privkey)); block != nil {
		// PKCS#1, SEC1 and encrypted PKCS#8 are PEM too. Handed to the bind
		// parser they fail with "no private key seen", which names neither the
		// problem nor the fix.
		return nil, fmt.Errorf("private key is a PEM %q block, but only unencrypted PKCS#8 (\"PRIVATE KEY\") is accepted; "+
			"'openssl pkey -in <file> -out <new file>' converts it", block.Type)
	} else {
		// BIND format: use existing logic
		switch rr := rr.(type) {
		case *dns.DNSKEY:
			pkc.K, err = rr.NewPrivateKey(privkey)
			if err != nil {
				lgSigner.Error("failed to read private key from string", "err", err)
				return nil, fmt.Errorf("error reading private key %q: %v", "**REDACTED**", err)
			}
			pkc.KeyType = dns.TypeDNSKEY
			pkc.Algorithm = rr.Algorithm
			pkc.KeyId = rr.KeyTag()
			pkc.DnskeyRR = *rr

		case *dns.KEY:
			pkc.K, err = rr.NewPrivateKey(privkey)
			if err != nil {
				return nil, fmt.Errorf("PrepareKeyCache: error parsing KEY private key: %v", err)
			}
			pkc.KeyType = dns.TypeKEY
			pkc.Algorithm = rr.Algorithm
			pkc.KeyId = rr.KeyTag()
			pkc.KeyRR = *rr

		default:
			return nil, fmt.Errorf("rr is of type %T", rr)
		}

		// Extract PrivateKey field from BIND format YAML
		var bpk BindPrivateKey
		err = yaml.Unmarshal([]byte(privkey), &bpk)
		if err != nil {
			// log.Printf("PrepareKeyCache: Error from yaml.Unmarshal(): %v", err)
			return nil, fmt.Errorf("error from yaml.Unmarshal(): %v", err)
		}
		privKeyBase64 = bpk.PrivateKey
	}

	pkc.PrivateKey = privKeyBase64

	// Every supported DNSSEC algorithm — built-in (RSA/ECDSA/Ed25519)
	// or registered via dns.RegisterAlgorithm — returns a private key
	// that satisfies crypto.Signer. Assert that once, in algorithm-
	// agnostic form, instead of branching per algorithm number.
	signer, ok := pkc.K.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("private key for algorithm %s does not satisfy crypto.Signer",
			dns.AlgorithmToString[pkc.Algorithm])
	}
	pkc.CS = signer

	// PKCS#8 PEM is the form that crosses the API. Unlike the BIND base64 in
	// pkc.PrivateKey it is algorithm-agnostic: RSA's BIND private-key format
	// has eight fields (Modulus, PrivateExponent, Prime1, ...) and no single
	// "PrivateKey:" line, so pkc.PrivateKey is empty for RSA and the server
	// has nothing to rebuild from. PEM covers every algorithm uniformly,
	// including the registered PQ ones.
	//
	// NOTE, for whoever adds the next algorithm: this makes a PKCS#8 codec a
	// hard requirement for SIGNING, not just for export. PrepareKeyCache is on
	// the READ path -- PrivateKeyCacheFromDB calls it for the signing-keys
	// snapshot and for every SIG(0) key load -- so an algorithm that can sign
	// but has no codec would not merely fail to export, it would fail to load
	// at all, and its zones would stop signing.
	//
	// That is safe today because every algorithm package ships a pkcs8.go
	// whose init() calls dnsalgpkcs8.Register: those in
	// dnssec-algorithms/registry, and the ones v2/algorithms registers itself
	// (ed448, algorithms/mldsa44). The codec therefore links in with the
	// algorithm package -- the two cannot be separated by accident. Keep it
	// that way: an algorithm package without a PKCS#8 codec is not usable in
	// tdns.
	pkc.PrivateKeyPEM, err = PrivateKeyToPEM(pkc.K)
	if err != nil {
		return nil, fmt.Errorf("error encoding private key for algorithm %s as PKCS#8 PEM: %v",
			dns.AlgorithmToString[pkc.Algorithm], err)
	}

	//	log.Printf("PrepareKeyCache: Zone: %s, algorithm: %s, keyid: %d,\nprivkey: %s,\npubkey: %s\npkc.K: %v",
	//		rr.Header().Name, dns.AlgorithmToString[pkc.Algorithm], pkc.KeyId, pkc.PrivateKey, pubkey, pkc.K)

	return &pkc, err
}

// PrivateKeyToPEM converts a crypto.PrivateKey to PKCS#8 PEM format.
// PrivateKeyToPEM converts a crypto.PrivateKey to a PKCS#8 PEM-encoded string.
// PrivateKeyToPEM converts a crypto.PrivateKey into a PKCS#8 PEM-encoded string.
//
// It returns the PEM-formatted private key. An error is returned if the provided
// private key is nil or if marshaling the key to PKCS#8 DER fails.
func PrivateKeyToPEM(privkey crypto.PrivateKey) (string, error) {
	if privkey == nil {
		return "", fmt.Errorf("private key is nil")
	}

	// Try Go's standard PKCS#8 marshaler first (handles RSA, ECDSA,
	// Ed25519). For algorithms it doesn't know — registered via
	// dns.RegisterAlgorithm and contributing a PKCS#8 codec via
	// dnssec-algorithms/pkcs8 — fall through to the registry.
	derBytes, err := x509.MarshalPKCS8PrivateKey(privkey)
	if err != nil {
		derBytes, err = dnsalgpkcs8.Marshal(privkey)
	}
	if err != nil {
		return "", fmt.Errorf("failed to marshal private key to PKCS#8: %v", err)
	}

	// Encode to PEM format
	pemBlock := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: derBytes,
	}

	pemBytes := pem.EncodeToMemory(pemBlock)
	return string(pemBytes), nil
}

// PEMToPrivateKey parses pemData as a PKCS#8 PEM-encoded private key and returns it as a crypto.PrivateKey.
//
// The input must contain a PEM block of type "PRIVATE KEY" encoded in PKCS#8. Returns an error if the input
// PEMToPrivateKey parses a PKCS#8 PEM-encoded private key and returns the corresponding crypto.PrivateKey.
// It returns an error if pemData is empty, if no PEM block can be decoded, if the PEM block type is not "PRIVATE KEY", or if PKCS#8 parsing fails.
func PEMToPrivateKey(pemData string) (crypto.PrivateKey, error) {
	if pemData == "" {
		return nil, fmt.Errorf("PEM data is empty")
	}

	// Decode PEM block
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("PEM block type is %q, expected \"PRIVATE KEY\"", block.Type)
	}

	// Parse PKCS#8 private key. Ask the registry first: it iterates the
	// codecs that algorithms registered via dns.RegisterAlgorithm
	// contribute (dnssec-algorithms/pkcs8), by OID, and answers
	// ErrUnsupported for every OID it has no codec for. Those go to Go's
	// standard parser (RSA, ECDSA, Ed25519).
	//
	// The order matters since Go 1.27: x509.ParsePKCS8PrivateKey also
	// reads ML-DSA keys in the seed form, and hands back a
	// *crypto/mldsa.PrivateKey. The registered algorithm, and everything
	// that type-switches on its key (export, key comparison, the DNSSEC
	// signer), works on the CIRCL type. With the stdlib parser first, a
	// seed-form ML-DSA key would load as the wrong type.
	privkey, rerr := dnsalgpkcs8.Parse(block.Bytes)
	if rerr == nil {
		return privkey, nil
	}
	if !errors.Is(rerr, dnsalgpkcs8.ErrUnsupported) {
		return nil, fmt.Errorf("failed to parse PKCS#8 private key: %v", rerr)
	}
	privkey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS#8 private key: stdlib: %v; registry: no codec for the algorithm OID", err)
	}

	return privkey, nil
}

// IsPEMFormat detects if a stored private key is in PKCS#8 PEM format (new format).
// It returns true if the data decodes to a PEM block of type "PRIVATE KEY"; otherwise false.
func IsPEMFormat(keyData string) bool {
	if keyData == "" {
		return false
	}
	block, _ := pem.Decode([]byte(keyData))
	return block != nil && block.Type == "PRIVATE KEY"
}

// ParsePrivateKeyFromDB parses a private key from the database, detecting whether
// it's in old BIND format or new PEM format, and returns a crypto.PrivateKey.
// ParsePrivateKeyFromDB parses a private key stored in the database, accepting either
// PKCS#8 PEM (new) or legacy BIND private-key formats.
//
// It returns the parsed crypto.PrivateKey, the DNSSEC algorithm numeric code, and a
// BIND-format private-key string suitable for backward compatibility. An error is
// ParsePrivateKeyFromDB parses a stored private key (either PKCS#8 PEM or legacy BIND format)
// and returns the crypto.PrivateKey, the DNSSEC algorithm numeric code, and a BIND-format
// private-key string suitable for use with PrepareKeyCache.
//
// If the input `privatekey` is detected as a PKCS#8 PEM, the function parses it and derives
// a BIND-format private-key string from `keyrrstr` (a DNSKEY/KEY RR string) for compatibility.
// If `privatekey` is not PEM, it is treated as the legacy BIND private-key material and is
// wrapped into a full BIND-format string. The `algorithm` parameter is validated and converted
// to the corresponding DNSSEC algorithm code.
//
// Returns an error if the algorithm is unknown, PEM decoding/parsing fails, the public key RR
// cannot be parsed, conversion to BIND format fails, or the legacy BIND parsing logic fails.
// PrivateKeyCacheFromDB builds a PrivateKeyCache from a keystore row, without
// ever round-tripping the key through BIND format.
//
// This exists because ParsePrivateKeyFromDB does the opposite: for a stored
// PKCS#8 PEM it parses the key correctly and then THROWS THE RESULT AWAY,
// re-deriving a BIND-format blob via dns.DNSKEY.PrivateKeyString() for the
// caller to hand back to PrepareKeyCache. PrepareKeyCache then takes its BIND
// branch and re-parses with dns.DNSKEY.NewPrivateKey(), which dispatches on the
// algorithm CODEPOINT. So any key written under a codepoint that has since been
// renumbered failed with a bare "dns: bad private key" -- even though the PEM
// had just parsed cleanly moments earlier. That took out slhdsa128s.foo and
// cpt.p.axfr.net on the gocpt101 testbed: zones served, but signing was dead.
//
// PrepareKeyCache already detects and handles PEM properly. The only thing it
// cannot do is take the legacy bare-base64 form, which has no BIND header --
// so wrap that case and pass everything else straight through.
func PrivateKeyCacheFromDB(privatekey, algorithm, keyrrstr string) (*PrivateKeyCache, uint8, error) {
	alg, ok := dns.StringToAlgorithm[strings.ToUpper(algorithm)]
	if !ok {
		return nil, 0, fmt.Errorf("unknown algorithm: %s", algorithm)
	}

	keydata := privatekey
	if !IsPEMFormat(privatekey) {
		// Legacy rows hold the bare base64 with no "Private-key-format:"
		// header; PrepareKeyCache's BIND branch needs the full blob.
		var err error
		keydata, err = PrivKeyToBindFormat(privatekey, algorithm)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to convert stored key to BIND format: %v", err)
		}
	}

	pkc, err := PrepareKeyCache(keydata, keyrrstr)
	if err != nil {
		return nil, 0, err
	}
	return pkc, alg, nil
}

// Deprecated: use PrivateKeyCacheFromDB. This returns a BIND-format string even
// for PEM input, which forces callers through a codepoint-sensitive re-parse.
func ParsePrivateKeyFromDB(privatekey, algorithm, keyrrstr string) (crypto.PrivateKey, uint8, string, error) {
	var privkey crypto.PrivateKey
	var alg uint8
	var bindFormat string
	var err error

	// Parse algorithm string to uint8
	alg, ok := dns.StringToAlgorithm[strings.ToUpper(algorithm)]
	if !ok {
		return nil, 0, "", fmt.Errorf("unknown algorithm: %s", algorithm)
	}

	if IsPEMFormat(privatekey) {
		// New format: PKCS#8 PEM
		privkey, err = PEMToPrivateKey(privatekey)
		if err != nil {
			return nil, 0, "", fmt.Errorf("failed to parse PEM private key: %v", err)
		}

		// For backward compatibility, we need to create a BIND format string
		// so that PrepareKeyCache can work. We'll parse the public key RR to get the algorithm.
		rr, err := dns.NewRR(keyrrstr)
		if err != nil {
			return nil, 0, "", fmt.Errorf("failed to parse public key RR: %v", err)
		}

		var bindPrivKeyStr string
		switch rr := rr.(type) {
		case *dns.DNSKEY:
			bindPrivKeyStr = rr.PrivateKeyString(privkey)
		case *dns.KEY:
			bindPrivKeyStr = rr.PrivateKeyString(privkey)
		default:
			return nil, 0, "", fmt.Errorf("unexpected RR type: %T", rr)
		}

		// PrivateKeyString() already returns the full BIND format string (with headers),
		// so we should use it directly instead of wrapping it again with PrivKeyToBindFormat
		bindFormat = bindPrivKeyStr
	} else {
		// Old format: BIND format
		// privatekey is just the base64 string, need to wrap it in BIND format
		bindFormat, err = PrivKeyToBindFormat(privatekey, algorithm)
		if err != nil {
			return nil, 0, "", fmt.Errorf("failed to convert to BIND format: %v", err)
		}

		// Parse using existing PrepareKeyCache logic
		pkc, err := PrepareKeyCache(bindFormat, keyrrstr)
		if err != nil {
			return nil, 0, "", fmt.Errorf("failed to prepare key cache: %v", err)
		}

		privkey = pkc.K
		// alg is already set from the algorithm parameter above
	}

	return privkey, alg, bindFormat, nil
}

// ReadPubKeys reads all ".key" public key files in the given directory and
// returns a mapping from each key's owner name to its dns.KEY record.
//
// If keydir is empty, the function returns an error. Only files with the
// ".key" suffix are processed; other files are ignored. Each processed file is
// parsed as a DNS RR and must be of type KEY; parse failures, unexpected RR
// ReadPubKeys reads all files with the ".key" suffix in the provided directory,
// parses each as a DNS KEY RR, and returns a map from the RR owner name to the
// dns.KEY value.
//
// The keydir parameter is the path to the directory containing public key files.
// Non-".key" files are ignored. If any filesystem operation fails or a file
// cannot be parsed as a DNS KEY RR, an error is returned.
func ReadPubKeys(keydir string) (map[string]dns.KEY, error) {

	var keymap = make(map[string]dns.KEY, 5)

	if keydir == "" {
		return nil, fmt.Errorf("error: key directory not specified in YAML config")
	}

	entries, err := os.ReadDir(keydir)
	if err != nil {
		return nil, fmt.Errorf("error from os.ReadDir(%s): %v", keydir, err)
	}

	for _, f := range entries {
		fname := f.Name()
		lgSigner.Debug("processing key file", "filename", fname)

		if strings.HasSuffix(fname, ".key") {
			// basename = strings.TrimSuffix(filename, ".key")
			pubfile := keydir + "/" + fname
			_, err = os.Stat(pubfile)
			if err != nil {
				return nil, fmt.Errorf("error opening public key file '%s': %v",
					pubfile, err)
			}
			pubkeybytes, err := os.ReadFile(pubfile)
			if err != nil {
				return nil, fmt.Errorf("error reading public key file '%s': %v",
					pubfile, err)
			}
			pubkey := string(pubkeybytes)
			rr, err := dns.NewRR(pubkey)
			if err != nil {
				return nil, fmt.Errorf("error reading public key '%s': %v", pubkey, err)
			}

			switch rr := rr.(type) {
			case *dns.KEY:
				keymap[rr.Header().Name] = *rr
			default:
				return nil, fmt.Errorf("error: rr is of type %T", rr)
			}

		} else {
			lgSigner.Debug("not a public key file, ignored", "filename", fname)
		}
	}

	return keymap, nil
}

// reconstructSigningKey resolves the usable private key for a keystore write.
//
// Shared by the SIG(0) and DNSSEC import paths, which previously carried this
// precedence verbatim in two places. Order matters:
//
//  1. K, if it is a real key. It is json:"-", so it is populated only
//     in-process and is nil for anything that arrived over the API. Type-assert
//     rather than nil-check: a half-succeeded decode can leave a non-nil but
//     unusable value (a string, a map) here, and every real private key type
//     implements crypto.Signer.
//  2. PrivateKeyPEM, the normal API path. PKCS#8 PEM covers every algorithm,
//     including RSA, which the BIND-base64 route below cannot represent.
//  3. The legacy BIND base64, for callers predating PrivateKeyPEM.
//
// rrstr is the matching public-key RR (KEY or DNSKEY) and wantType the RR type
// the caller expects, so a mismatched cache is rejected rather than silently
// reconstructed against the wrong record.
//
// The wantType check is FIRST, deliberately. It used to guard only the legacy
// branch below, which meant the two paths that actually run — an in-process K,
// or PrivateKeyPEM over the API — accepted a SIG(0) cache on the DNSSEC import
// and vice versa. The key then went into the wrong table, and for the DNSSEC
// direction pkc.DnskeyRR was zero-valued, so the row was written with an empty
// zone name. Both in-tree callers build the cache through PrepareKeyCache,
// which always sets KeyType, so requiring it costs nothing and closes the hole
// the comment above always claimed was closed.
func reconstructSigningKey(pkc *PrivateKeyCache, rrstr string, wantType uint16) (crypto.PrivateKey, error) {
	if pkc.KeyType != wantType {
		return nil, fmt.Errorf("key cache is for %s, but this operation needs %s (KeyType %d, wanted %d)",
			dns.TypeToString[pkc.KeyType], dns.TypeToString[wantType], pkc.KeyType, wantType)
	}
	if signer, ok := pkc.K.(crypto.Signer); ok {
		return signer, nil
	}
	if pkc.PrivateKeyPEM != "" {
		privkey, err := PEMToPrivateKey(pkc.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key PEM: %v", err)
		}
		return privkey, nil
	}
	bindFormat, err := PrivKeyToBindFormat(pkc.PrivateKey, dns.AlgorithmToString[pkc.Algorithm])
	if err != nil {
		return nil, fmt.Errorf("failed to convert private key to BIND format: %v", err)
	}
	reconstructed, err := PrepareKeyCache(bindFormat, rrstr)
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct private key: %v", err)
	}
	return reconstructed.K, nil
}
