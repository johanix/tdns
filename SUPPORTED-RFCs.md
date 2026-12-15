# Supported DNS RFCs

This document tracks DNS-related RFCs that are implemented (or partially implemented) in the TDNS codebase.

## Core DNS Specifications

### RFC 1035 - Domain Names - Implementation and Specification
**Status**: ✅ Fully Supported  
**Implementation**: Core DNS protocol implementation  
**Notes**: 
- Standard DNS message format, wire format, and record types
- Domain name encoding/decoding
- Standard query/response handling

---

## DNSSEC Specifications

### RFC 1982 - Serial Number Arithmetic
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/dnssec_validate.go`, `tdns/v2/cache/rrset_validate.go`  
**Notes**: 
- Used for DNSSEC validation period calculations
- Implements 32-bit serial arithmetic for SOA serial number comparisons

### RFC 4033, RFC 4034, RFC 4035 - DNSSEC Protocol Modifications
**Status**: ✅ Mostly Supported  
**Implementation**: `tdns/v2/dnssec_validate.go`, `tdns/v2/queryresponder.go`  
**Notes**: 
- DNSSEC validation support
- RRSIG, DNSKEY, NSEC, NSEC3 handling
- DO (DNSSEC OK) bit support
- Negative response handling (partially complete per README)

### RFC 9824 - Compact Denial of Existence for DNSSEC
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/queryresponder.go`, `tdns/v2/cache/rrset_validate.go`, `tdns/v2/edns0/edns0.go`, `tdns/cmdv2/dog/dog.go`  
**Notes**: 
- **CO (Compact Ok) Bit**: Full support for the CO bit (bit 14) in EDNS(0) OPT header TTL
  - Extracted in `ExtractFlagsAndEDNS0Options()` in `tdns/v2/edns0/edns0.go`
  - Supported in `dog` tool via `+CO` or `+COMPACT` option
- **Compact Denial Responses**: Complete implementation of compact denial format
  - **NXDOMAIN**: NSEC with owner=qname, bitmap containing exactly RRSIG, NSEC, NXNAME; Rcode=NXDOMAIN
  - **NODATA**: NSEC with owner=qname, bitmap containing RRSIG, NSEC, and existing types (not qtype); Rcode=NOERROR
  - Implemented in `addCDEResponse()` function
  - Rcode handling based on CO bit: CO=1 uses compact denial Rcode semantics, CO=0 uses traditional DNSSEC
- **Empty Non-Terminals (Section 3.2)**: an ENT is a name that exists, so it is answered
  NODATA with a bitmap of exactly RRSIG and NSEC — never NXNAME, which would assert that a
  name with descendants does not exist. `sendENTNodata()` in `v2/queryresponder.go`; the
  zone's ENTs are derived per snapshot by `entNamesFrom()` in `v2/zone_snapshot.go`
  - Not yet: the precomputed NSEC chain a zone can publish is built from its owner set and
    so carries no NSEC at an ENT
- **Unsigned Referrals (Section 3.4)**: Full support for adding NSEC to referral responses
  - NSEC covering the delegation point (zone cut)
  - Type bitmap contains NS, NSEC, RRSIG (indicating delegation point exists)
  - NextDomain correctly computed as leftmost label + "\000" + rest
  - Implemented in `addReferralNSEC()` function
- **NXNAME Query Rejection**: Explicit queries for NXNAME type are rejected
  - Returns RcodeFormatError with EDE code 30 ("Invalid Query Type")
  - NXNAME is only valid in NSEC type bitmaps, not as a query type
- **Validation Support**: Compact denial validation in `ValidateNegativeResponse()`
  - Detects compact denial NXDOMAIN (bitmap = RRSIG, NSEC, NXNAME)
  - Detects compact denial NODATA (qtype not in bitmap)
  - Modifies Rcode from NOERROR to NXDOMAIN when appropriate
- **Resolver (tdns-imr) response code restoration** (§5, §5.1), NSEC only: a
  compact denial is cached as NXDOMAIN (`CompactDenialNXDOMAIN()` in
  `handleNegative()`, independent of validation) and the rcode served follows
  the client (`negativeRcode()`): NXDOMAIN to a client without DO, NOERROR plus
  the NSEC to a DO client without CO (the NSEC reads as existence to a validator
  without NXNAME support), and NXDOMAIN plus the NSEC to a client with DO and CO
  - Without DO no NSEC/NSEC3 or RRSIG from the cached proof is served
- **CO echoed on responses** (§5.1): both responders set the Compact Answers OK
  flag on every response to a query that carried it — the flag says the
  responder speaks CO, and the NXDOMAIN rcode is the additional step §5.1
  describes for nonexistent names
- **Not implemented**: the NSEC3 form of compact denial (§4), where NXNAME is the
  sole entry in the bitmap under a hashed owner. Recognising it needs the qname
  hashed under the NSEC3 parameters, and tdns has no NSEC3 denial validation yet,
  so an NSEC3 compact denial is still served as the NODATA its rcode claims

---

## Extended DNS Error (EDE)

### RFC 8914 - Extended DNS Errors
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/edns0/edns0_ede.go`  
**Notes**: 
- Full support for EDE codes in EDNS(0) options
- Standard EDE codes from RFC 8914
- Custom EDE codes in the RFC 8914 Private Use range (49152+) for TDNS-specific errors:
  - SIG(0) key management errors
  - Zone state errors
  - Delegation sync errors
  - TSIG validation errors
- EDE codes are attached to responses when validation fails or errors occur

---

## DNS Error Reporting

### RFC 9567 - DNS Error Reporting
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/edns0/edns0_er.go`, `tdns/v2/defaultqueryhandlers.go`, `tdns-apps/cmd/reporter`  
**Notes**: 
- **EDNS(0) ER Option (Option Code 18)**: Full support for adding and extracting the Error Reporting option
  - Implemented in `tdns/v2/edns0/edns0_er.go`
  - Support in `dog` tool via `+ER=agent.domain` option
- **Error Channel Queries**: Full support for receiving and parsing error channel queries
  - QNAME format: `_er.<orig qtype>.<orig-qname>.<ede code>._er.<agent domain>`
  - Implemented in `ErrorChannelReporter()` function
  - tdns-reporter can act as a monitoring agent
- **Integration**: 
  - ER option extraction in `ExtractFlagsAndEDNS0Options()`
  - Error channel query handling in `DefaultQueryHandler()` for reporter app type
- **Report-Channel in a child's UPDATEs** (§6.1): with
  `parentsync.update.report-channel` set, every UPDATE a child sends its
  parent (delegation sync, DS delivery, bootstrap, key roll, null UPDATE)
  carries the option naming that agent domain, inside the OPT and so covered
  by the SIG(0) (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Sending the
  UPDATE"; `signChildUpdate`, `tdns/v2/childsync_null_update.go`)

---

## DNS UPDATE and SIG(0)

### RFC 2931 - DNS Request and Transaction Signatures (SIG(0))
**Status**: ✅ Supported  
**Implementation**: `tdns/v2/sign.go`, `tdns/v2/sig0_validate.go`, `tdns/v2/update_response_auth.go`, and `SignResponse`/`VerifyResponse` in the johanix/dns fork  
**Notes**: 
- **Request signatures**: a child signs its UPDATEs with its SIG(0) key; the
  UPDATE Receiver verifies the signature over the request as received, not
  over a re-pack (`requestWire`)
- **Response signatures (§3.1)**: an UPDATE Receiver that publishes a KEY at
  its DSYNC UPDATE target signs every answer to a delegation-management
  UPDATE with it, whatever the RCODE, signer name = the target. The signature
  covers the request as received, SIG(0) included, and then the response, so
  an answer cannot be replayed as the answer to another UPDATE. An answer to
  a TSIG-signed UPDATE is TSIG-signed instead
- **Response verification**: the child verifies the answer over the bytes it
  sent and the bytes it received. With a trusted receiver key (DNSSEC-secure
  KEY and DSYNC RRsets, or trusted in the truststore) an answer that does not
  verify is disregarded and the UPDATE retried, after one fresh lookup of the
  KEY; with none, once the KEY lookup has settled that, the answer is acted
  on unauthenticated, and a KEY lookup that fails has it disregarded

### draft-ietf-dnsop-delegation-mgmt-via-ddns-03 - Delegation Management via SIG(0)-signed DNS UPDATE
**Status**: ✅ Implemented (Internet-Draft, version -03)  
**Implementation**: `tdns/v2/updateresponder.go` (UPDATE Receiver), `tdns/v2/childsync_utils.go`, `tdns/v2/delsync_*.go`, `tdns/v2/ops_key.go` (child)  
**Notes**: 
- Bootstrap by a self-signed UPDATE, validation by at-apex, via-ns,
  unsigned or manual, key rollover, and the null UPDATE by which the child
  learns what the parent holds about its key
- Mutual authentication (§"Mutual Authentication"), as RFC 2931 above
- The KeyState EDNS(0) option of earlier versions is neither sent nor
  answered

---

## DNS Record Types

### RFC 9859 - Generalized NOTIFY (DSYNC)
**Status**: ✅ Supported  
**Implementation**: `tdns/v2/core/rr_dsync.go` (the record); `tdns/v2/ops_dsync.go` (publication); `tdns/v2/imr/dsync_lookup.go` (discovery)  
**Notes**: 
- **The record:** the RRtype field is a mnemonic or `TYPEnnn`, the scheme a mnemonic or any number 0–255, the port 0–65535. Rdata that ends before the target is refused.
- **Selection:** a record with the null scheme 0, port 0 or the root as its target is never used.
- **Names:** `_dsync.<zone>` and `<child>._dsync.<zone>`; at the root, `_dsync.` and `<tld>._dsync.`.
- **Schemes:** NOTIFY (1) as in the RFC. UPDATE (2), SCANNER (3) and API (4) are tdns's own and are not assigned in the IANA registry, whose 2–127 range is the IETF's to assign. MSUPDATE (129) and REPORT (130) are private use.
- Used for child-to-parent synchronization by NOTIFY, DNS UPDATE and the API.

### RFC 7477 - Child-to-Parent Synchronization in DNS (CSYNC)
**Status**: ✅ Partially Supported  
**Implementation**: `tdns/v2/ops_csync.go` (child); `tdns/v2/scanner.go` (`ProcessCSYNCNotify`), `tdns/v2/delegation_csync.go`, `tdns/v2/scanner_trust.go` (parent)  
**Notes**: 
- **Child:** publishes a CSYNC with the `immediate` flag and the type bitmap `A NS AAAA`, replacing the previous record rather than adding to it.
- **Parent:** a NOTIFY(CSYNC) starts a scan that copies the child's NS RRset and in-bailiwick glue into the parent's delegation.
- **DNSSEC (§2, §3):** under a parent zone delegation policy with `require-dnssec: true`, the SOA, the CSYNC and all data copied from the child must validate Secure, or nothing is processed. Under `require-dnssec: false` nothing is validated, and the scan result says so.
- **Limits:** only immediate processing; `soaminimum` is honoured, per nameserver (RFC 9975 below). Glue for a nameserver that cannot be reached is left as it is.

### RFC 7344 - Automating DNSSEC Delegation Trust Maintenance (CDS)
**Status**: ✅ Partially Supported  
**Implementation**: `tdns/v2/ops_cds.go`, `tdns/v2/ds_engine.go` (child); `tdns/v2/scanner.go` (`ProcessCDSNotify`), `tdns/v2/scanner_trust.go` (parent)  
**Notes**: 
- **Child (§4):** the DS engine publishes CDS records derived from the zone's KSKs, and the CDNSKEY for the same keys in the same update. Under a DNSSEC policy with `cdnskey: false` the CDS goes out alone. A CDS naming a key tdns holds no copy of also goes out alone, and the log says so.
- **Parent:** a NOTIFY(CDS) starts a scan that turns the CDS RRset every child nameserver serves into the child's DS RRset. The CDNSKEY is checked against it (RFC 9975 below).
- **DNSSEC (§6.2):** for a child that has a DS, the CDS must validate Secure under a parent zone delegation policy with `require-dnssec: true`.
- **Not yet:** the §4.1 signer rule, a key in the DS RRset signing the CDS. tdns signs CDS with its ZSKs, so the signer and the parent's check change together: [tdns#641](https://github.com/johanix/tdns/issues/641).

### RFC 9975 - Consistency of CDS/CDNSKEY and CSYNC
**Status**: ✅ Partially Supported  
**Implementation**: `tdns/v2/cdnskey.go`, `tdns/v2/scanner.go` (`ProcessCDSNotify`, `ProcessCSYNCNotify`)  
**Notes**: 
- **§3.1, CDS and CDNSKEY:** the parent fetches the CDNSKEY from the nameservers the CDS came from. Nameservers that disagree on it, or a CDNSKEY whose keys are not the keys the SHA-256 CDS records name, make the scan change nothing. CDS records of other digest types take no part.
- **Local policy, not 9975:** a child that serves no CDNSKEY at any nameserver is accepted as CDS-only, and the scan log says so. This keeps CDS-only children working, tdns children of older builds among them.
- **Child:** publishes CDS and CDNSKEY together, so they agree by construction.
- **§3.2, CSYNC:** the immediate flag and the type bitmap of the CSYNC, and the NS and glue it names, must be the same at every nameserver that answers. The SOA serial, the CSYNC serial field and the `soaminimum` flag may differ between nameservers, as they do for a zone that several providers sign: each nameserver's CSYNC is judged against the SOA that nameserver serves, and its SOA serial must be the same after the scan as before it. Nameservers that come to different answers on whether the CSYNC may be processed make the scan change nothing.
- **Not yet ([tdns#754](https://github.com/johanix/tdns/issues/754)):** every address of every nameserver, retries and the older-CDS guard.

### RFC 8078 - Managing DS Records from the Parent via CDS/CDNSKEY (CDNSKEY)
**Status**: ✅ Partially Supported  
**Implementation**: `tdns/v2/scanner.go`, `tdns/v2/scanner_trust.go` (parent)  
**Notes**: 
- **Delete (§4):** only the exact delete, one CDS record `0 0 0 00` (a digest of one zero byte on the wire), removes the child's DS RRset; for a child with no DS it changes nothing. Any other CDS RRset holding an algorithm-0 record (a delete beside real records, two deletes, an algorithm-0 record with a real key tag, digest type or digest) breaks §4 and is refused, with or without a DS, as RFC 7344 §4.1 requires. A `parentsync-proxy` agent delivers the exact delete as a DS withdrawal. tdns does not publish the delete CDS as a child.
- **Bootstrap (§3):** a child with no DS gets its first DS only through a mechanism the parent zone's delegation policy lists. `at-apex` accepts the apex CDS after one check under `require-dnssec: false`, and refuses when `scanner.at-apex.checks` is above 1, since repeated checks (§3.3) are not implemented. Under `require-dnssec: true` the apex CDS of a child without a DS is not Secure, so the first DS comes through `via-ns` (RFC 9615).
- **CDNSKEY:** a child publishes the CDNSKEY with its CDS. The parent acts on CDS and reads the CDNSKEY only to check it against the CDS. The CDNSKEY delete `0 3 0 AA==` agrees only with the exact delete CDS. A secondary republishes a customer's CDNSKEY at the RFC 9615 signaling names.

### RFC 9460 - Service Binding and Parameter Specification via the DNS (SVCB)
**Status**: ✅ Supported  
**Implementation**: `tdns/v2/ops_svcb.go`  
**Notes**: 
- SVCB record type support
- Used for DNS transport signaling
- Supports IPv4/IPv6 hints and port specification
- At a DSYNC UPDATE target (draft-ietf-dnsop-delegation-mgmt-via-ddns-03): a ServiceMode record with TargetName "." carrying the bootstrap methods (private-use key 65282, one octet per method) and the UPDATE Receiver's DoT/DoQ/DoH listeners as `alpn`, `port` and `dohpath` (RFC 9461). A child reads only such records, and rejects the RRset when the bootstrap value is malformed (§2.2)

### RFC 9461 - Service Binding Mapping for DNS Servers (HTTPS)
**Status**: ✅ Supported  
**Implementation**: Standard DNS record type support  
**Notes**: 
- HTTPS record type (SVCB alias) support
- Used for DNS-over-HTTPS service discovery

---

## DNSSEC Bootstrapping

### RFC 9615 - Automatic DNSSEC Bootstrapping Using Authenticated Signals from the Zone's Operator
**Status**: ✅ Supported (both sides)
**Implementation**: `tdns/v2/signal_republish.go` (producer), `tdns/v2/scanner.go` and `tdns/v2/truststore_verify.go` (consumers)
**Notes**:
- **The signaling names**: a child's bootstrap records are published in the
  zone of each of the child's *nameservers*, under
  `_dsboot.<child>._signal.<ns>`, so a parent can fetch them over the child's
  own delegation and DNSSEC-validate them under the nameserver's keys rather
  than the child's. `signalOwnerName()` is the single spelling of that name,
  shared by the producer and both consumers so they cannot drift.
- **Consumer, parent side** (`queryCDSAtSignalingNames`, `tdns/v2/scanner.go`):
  when the delegation policy bound to the parent zone lists `via-ns`, a
  NOTIFY(CDS) for a child with no DS is verified this way. It queries CDS at the
  signaling name under each *out-of-bailiwick* NS via the IMR, requires each
  answer to be DNSSEC-validated when the policy has `require-dnssec: true`,
  requires every NS to agree, and checks the result against a direct query to
  the child; any failure refuses the NOTIFY. A child whose NS are all
  in-bailiwick has no signaling name. `at-apex` is then the only mechanism
  left, and under `require-dnssec` it cannot bootstrap a first DS: without a
  DS at the parent, the apex CDS is not Secure.
- **Consumer, SIG(0) side** (`childKeyRequest.viaNs`, `tdns/v2/truststore_verify.go`):
  the same lookup, through the same code (`askSignalingNames`), for a child's
  SIG(0) `KEY` at `_sig0key.<child>._signal.<ns>`: the via-ns validation
  method of draft-ietf-dnsop-delegation-mgmt-via-ddns-03, for a child with no
  DS, before its bootstrapped key is trusted. Every out-of-bailiwick NS's
  signaling name must hold a DNSSEC-validated copy, and the apex `KEY` RRset
  from every NS (at the first of its addresses that answers) must equal it. That name belongs to `draft-ietf-dnsop-delegation-mgmt-via-ddns`, which
  reuses the `_signal` label RFC 9615 registered in the "Underscored and
  Globally Scoped DNS Node Names" registry (RFC 8552).
- **Producer** (`tdns/v2/signal_republish.go`): tdns publishes at these names for
  the zones it serves, in two paths.
  - A **secondary** with the `use-hsyncparam` zone option republishes a
    transferred zone's apex `CDS`/`CDNSKEY` (and SIG(0) `KEY`) at the signaling
    names owned by that zone's nameservers, into whichever zone this server
    holds as primary. The instruction comes from the zone owner, via the
    `pubcds` and `pubkey` flags of the apex HSYNCPARAM record
    (`draft-leon-dnsop-signaling-zone-owner-intent`) -- which is how tdns avoids
    RFC 9615 §3.1's alternative of *scanning* customer zones for
    bootstrap-shaped content and inferring intent. Publication is change-gated
    and skips any nameserver whose zone is not served here as primary. See
    [guide/special-features.md](guide/special-features.md#18-secondary-publishing-a-customers-bootstrap-records-at-the-_signal-names).
  - A **child** whose own SIG(0) bootstrap ceremony selects the `via-ns` method
    publishes its KEY at the signaling name before sending the self-signed
    UPDATE, so the parent's verification finds it. The publication is confirmed
    (waited on to actually apply), not merely enqueued, and `via-ns` is offered
    only when at least one of the zone's nameservers is served here as primary.
- **Withdrawal**: a published record is deleted again when nothing justifies it
  any more -- the `use-hsyncparam` option removed, the flag dropped from the
  child's HSYNCPARAM, the nameserver dropped from the child's apex NS RRset, the
  child zone removed from this server, or `parentsync` turned off for a zone
  whose `via-ns` bootstrap published a KEY. Only records tdns itself published are
  ever deleted: publication is recorded in the keystore, and that record is the
  authority for the delete, so a signal name an operator maintains by hand in the
  same zone is left alone.

---

## Zone Management

### RFC 8976 - Message Digest for DNS Zones (ZONEMD)
**Status**: ✅ Fully Supported (SIMPLE scheme; SHA-384 and SHA-512)
**Implementation**: `tdns/v2/zonemd.go`, `tdns/v2/zonemd_publish.go`, `tdns/v2/zonemd_verify.go`, `tdns/v2/zonemd_cache.go`, `tdns/v2/cli/zone_zonemd_cmds.go`
**Notes**:
- **Digest**: SIMPLE scheme (the only one defined), SHA-384 (§5 codepoint 1)
  and SHA-512 (codepoint 2). Canonical ordering per RFC 4034 §6.1/§6.3,
  RDATA domain-name case folding per §6.2, and the §3.3.1 exclusions
  (apex ZONEMD, the RRSIGs covering it, out-of-zone names, duplicates).
  Checked against the RFC's Appendix A vectors and cross-checked against
  dnspython's independent implementation.
- **Publishing** (`publish-zonemd` zone option): the digest is computed and
  signed INSIDE every publish, over the snapshot that publish installs, so
  `ZONEMD.Serial` always equals the SOA serial being served and the digest
  always describes what a recipient receives — over AXFR, over IXFR or from
  the zone file. Works on unsigned zones; not part of the DNSSEC policy.
  One ZONEMD RR per configured algorithm (`zonemd.algorithms`).
- **Verification** (`verify-zonemd` zone option): the apex ZONEMD is checked
  before a zone is adopted, on every load from file and every inbound
  transfer. `zonemd.on-verify-failure` selects `refuse` (default) or `warn`.
  An unimplemented scheme or hash algorithm is reported as *unsupported*
  rather than invalid — reserved codepoints are how a publisher says
  "not for you".
- **Operator surface**: `tdns-cli auth zone zonemd status|verify` (exits
  non-zero on a bad digest) and `dog AXFR ... +zonemd` for verifying a
  remote zone. `+ignoreserial` / `--ignore-serial` digest against the serial
  each ZONEMD names, as a diagnostic.
- **Cost**: the canonical wire form is cached per owner name, bounded by
  `zonemd.wire-cache-max-bytes`, so a publish re-renders only the names it
  changed.
- **Not implemented**: no scheme other than SIMPLE, which is the only one
  the registry defines.

---

### RFC 9432 - DNS Catalog Zones
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/catalog.go`, `tdns/v2/apihandler_catalog.go`, `tdns/v2/cli/catalog_cmds.go`, `tdns/v2/refreshengine.go`  
**Notes**: 
- **Catalog Zone Format**: Full support for RFC 9432 catalog zone structure
  - Version TXT record: `version.{catalog-zone}. IN TXT "2"` (required)
  - Member zone PTR records: `{hash}.zones.{catalog-zone}. IN PTR {member-zone}`
  - Group TXT records: `group.{hash}.zones.{catalog-zone}. IN TXT "group1" "group2"` (multiple groups per zone)
  - Invalid. NS records for autozones (recommended by RFC)
- **Catalog Zone Parsing**: Complete implementation of catalog zone parsing
  - Extracts member zones and their associated groups
  - Categorizes groups into service groups, signing groups, and meta groups
  - Handles multiple groups per zone via TXT record RDATA
- **Auto-Configuration**: Full support for automatic zone configuration from catalog zones
  - Policy-based auto-configuration (`catalog.policy.zones.add: auto`)
  - Meta group configuration for upstream, store, and zone options
  - Automatic zone transfer initiation for newly configured zones
  - Manual configuration always takes precedence over catalog entries
- **Primary and Secondary Catalog Zones**: Catalog zones can be configured as either primary or secondary
  - Primary catalog zones persist across restarts
  - Secondary catalog zones are transferred via AXFR
- **CLI Management**: Complete CLI support for catalog zone operations
  - `catalog create` - Create a new catalog zone
  - `catalog zone add/delete/list` - Manage member zones in catalog
  - `catalog group add/delete/list` - Manage groups in catalog
  - `catalog zone group add/delete` - Associate groups with member zones
- **API Endpoints**: REST API support for catalog zone management
  - `/api/v1/catalog` endpoint for all catalog operations
  - JSON-based request/response format
- **Configuration Validation**: Comprehensive validation of catalog zone configuration
  - Hard fail if catalog zone is configured but `catalog:` section is missing
  - Validation of group references (missing groups, insufficient group configuration)
  - Error state tracking for catalog zones with configuration issues
- **Integration**: Catalog zone processing integrated into refresh engine
  - Automatic parsing after catalog zone transfers
  - Callback system for applications to react to catalog zone updates
  - Support for multiple catalog zones per server

---

## DNS Transports

### RFC 7858 - Specification for DNS over Transport Layer Security (DoT)
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/dot.go`  
**Notes**: 
- Full DoT server and client support
- TLS 1.3 minimum version
- ALPN protocol negotiation ("dot")
- Supported in tdns-server, tdns-imr, and dog

### RFC 8484 - DNS Queries over HTTPS (DoH)
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/doh.go`  
**Notes**: 
- Full DoH server and client support
- GET and POST methods
- Base64 URL encoding for GET requests
- Supported in tdns-server, tdns-imr, and dog

### RFC 9250 - DNS over Dedicated QUIC Connections (DoQ)
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/doq.go`  
**Notes**: 
- Full DoQ server and client support
- QUIC stream handling
- TLS 1.3 with "doq" ALPN
- Supported in tdns-server, tdns-imr, and dog

### RFC 9462 - Discovery of Designated Resolvers (DDR)
**Status**: ✅ Supported (resolver side)  
**Implementation**: `tdns/v2/imr/imr_ddr.go`, `tdns/v2/imr_daemon.go`  
**Notes**: 
- tdns-imr answers `_dns.resolver.arpa. SVCB` with the DoT, DoQ and DoH listeners it runs, under `imrengine.ddr.target-name`; NODATA without one
- The answer has no A or AAAA for the target in the additional section, a deliberate departure from the SHOULD in §4: the resolver's addresses are the records' ipv4hint and ipv6hint
- `resolver.arpa` is a locally served zone: never forwarded or iterated, NODATA for every other question (§6.4)
- Verified discovery (§4.2) needs the resolver's addresses as iPAddress subjectAltNames in `listeners.certfile`

---

## EDNS(0) Options

### RFC 6891 - Extension Mechanisms for DNS (EDNS(0))
**Status**: ✅ Fully Supported  
**Implementation**: `tdns/v2/edns0/` package  
**Notes**: 
- Base EDNS(0) support
- DO (DNSSEC OK) bit
- Version negotiation (§6.1.3): tdns-imr answers a request with an EDNS
  version above 0 with BADVERS in a version 0 OPT, on every transport
  (`edns0.BadVersResponse()`). tdns-auth does not check the version yet.
- Custom EDNS(0) options:
  - OTS (Option Code 65001) - Transport Signaling
  - KeyState (Option Code 65002) - SIG(0) key state communication; the
    codec only, the option is neither sent nor answered (see below)
  - Report (Option Code 65003) - Error reporting
  - PRIVACY (Option Code 65007) - transport privacy request (query) and
    status (response), one octet
  - ER (Option Code 18) - Error Reporting (RFC 9567)

---

## Experimental/Proprietary Features

### HSYNC / HSYNC2 Records
**Status**: ✅ Implemented (Experimental)  
**Implementation**: `tdns/v2/core/rr_hsync.go`, `tdns/v2/core/rr_hsync2.go`  
**Notes**: 
- Zone owner signaling for multi-provider setups
- Not yet standardized
- Used for expressing zone owner intent to DNS providers

### DELEG Record
**Status**: ✅ Partially Implemented (Experimental)  
**Implementation**: `tdns/v2/core/rr_deleg.go`  
**Notes**: 
- Authoritative part of DELEG record
- Discussed in dd@ietf.org working group
- Used for delegation management

### TSYNC Record
**Status**: ✅ Implemented (Experimental)  
**Implementation**: `tdns/v2/core/rr_tsync.go`  
**Notes**: 
- Transport signaling without using SVCB
- Alternative to SVCB for transport discovery

### KeyState EDNS(0) Option
**Status**: Codec only (Proprietary)  
**Implementation**: `tdns/v2/edns0/edns0_keystate.go`  
**Notes**: 
- Custom EDNS(0) option for SIG(0) key state communication
- No longer on the wire: under draft-ietf-dnsop-delegation-mgmt-via-ddns-03
  the child learns what the parent holds about its key from the RCODE of a
  null UPDATE, and a query carrying the option gets the answer it would get
  without it
- The type, its constants and `KeyStateToString` remain: the child reports
  the parent's answer to a null UPDATE as a KeyState code

---

## Implementation Notes

### Completeness Levels

- **✅ Fully Supported**: Complete implementation of the RFC specification
- **✅ Mostly Supported**: Major features implemented, some edge cases may be incomplete
- **✅ Partially Supported**: Core functionality implemented, some features may be missing
- **✅ Supported**: Basic support for the feature, may need additional work for full compliance

### Areas for Future Enhancement

- **IXFR Support**: Currently only AXFR is supported
- **TSIG Support**: SIG(0) is supported, but TSIG is not yet implemented
- **Full Negative Response Handling**: Some edge cases in DNSSEC negative responses may need work
- **ALPN Signaling Caching**: Planned but not yet implemented in tdns-imr

---

## Last Updated

**Date**: 2025-01-16

This document was last updated based on codebase analysis. RFC support status should be verified against the actual implementation when making changes.

