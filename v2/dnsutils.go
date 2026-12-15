/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
	// "github.com/gookit/goutil/dump"
)

func (zd *ZoneData) ReadZoneFile(ctx context.Context, filename string, force bool) (bool, uint32, error) {
	zd.Logger.Printf("ReadZoneFile: zone: %s", zd.ZoneName)

	f, err := os.Open(filename)
	if err != nil {
		return false, 0, fmt.Errorf("ReadZoneFile: Error: failed to read %s: %v", filename, err)
	}
	// The handle was never closed, on any path. It leaked on success too --
	// every zone load, for as long as it took the finalizer to notice -- so a
	// server reloading zones often could accumulate descriptors it was not
	// using. Cancellation makes the same leak easier to reach, since a parse
	// now returns before EOF, but it did not introduce it.
	//
	// Safe as a defer: ParseZoneFromReader consumes the reader within the call
	// and does not retain it past return.
	defer f.Close()

	return zd.ParseZoneFromReader(ctx, bufio.NewReader(f), force, filename)
}

// ReadZoneData parses a zone from a string already in memory.
//
// Deliberately not context-aware, and deliberately not a TODO. The cancellation
// check inside ParseZoneFromReader exists for the file path, where parsing is
// the long uninterruptible stretch of a refresh that a shutdown may need to
// abandon. Here the caller already holds the entire zone: there is no I/O to
// abort, and threading a context to reach this call would mean adding one to
// CreateAutoZone and to a dozen test helpers for no cancellation anyone can
// observe. If a caller ever parses a string large enough for that to be wrong,
// give this function a ctx then.
func (zd *ZoneData) ReadZoneData(zoneData string, force bool) (bool, uint32, error) {
	zd.Logger.Printf("ReadZoneData: zone: %s", zd.ZoneName)
	return zd.ParseZoneFromReader(context.Background(), strings.NewReader(zoneData), force, "")
}

// The receiver must be a ZoneData the caller owns exclusively. This writes the
// file identity fields (fileSerial, fileDigest) directly and without taking
// zd.mu, so parsing into a zone other goroutines can already observe is a data
// race against every reader of that state.
//
// The lock is deliberately NOT taken here: several callers construct a zone and
// parse into it before anyone else can see it, and one of them would have to
// hold zd.mu across the parse to be correct -- which would deadlock. The
// invariant belongs to the caller instead. FetchFromFile shows the pattern for
// a registered zone: parse into a scratch new_zd, then copy the fields across
// under the lock.
func (zd *ZoneData) ParseZoneFromReader(ctx context.Context, r io.Reader, force bool, filename string) (bool, uint32, error) {
	// Safe here for the reason the comment above gives: the caller owns this
	// ZoneData exclusively. Every path that builds a ZoneData already folds the
	// name, but this is the one gate a zone must pass to acquire any data at
	// all, and the owner map it is about to fill is keyed canonically -- a zone
	// arriving with an unfolded name would not find its own apex.
	zd.normalizeZoneName()
	zd.Logger.Printf("ParseZoneFromReader: zone: %s", zd.ZoneName)

	switch zd.ZoneStore {
	case MapZone:
		zd.Data = core.NewNameMap[OwnerData]()
	default:
		return false, 0, fmt.Errorf("ParseZoneFromReader: zone store %d not supported", zd.ZoneStore)
	}
	// Whatever was counted before describes data that has just been dropped.
	zd.inRecords = recordCount{}

	// The origin starts at the zone's own name, as in BIND, NSD and Knot: "@"
	// and every relative name before a $ORIGIN line are relative to the zone.
	// An $INCLUDE without an origin of its own inherits the one in effect.
	//
	// It used to start empty, which refused "@" and any relative name outright
	// -- so the commonest shape of zone file did not load -- and refused a
	// relative NS target missing its trailing dot only as a side effect.
	// CheckDoubledZoneSuffix below refuses that mistake on purpose now.
	zp := dns.NewZoneParser(r, dns.Fqdn(zd.ZoneName), filename)
	zp.SetIncludeAllowed(true)

	// A primary's zone file is operator-authored input, so catch likely missing
	// trailing dots there. A secondary's saved file is a copy of data accepted
	// from its primary; rejecting a name here would make the copy unusable on
	// restart even though the secondary did not author it. The zone option also
	// opts a primary out when it intentionally uses doubled names.
	// A nil report checks nothing.
	var doubled *DoubledSuffixReport
	if zd.ZoneType != Secondary && !zd.Option(OptAllowDoubledSuffix) {
		doubled = NewDoubledSuffixReport(zd.ZoneName)
	}

	firstSoaSeen := false
	checkedForUnchanged := false
	serialChanged := false // Track whether serial actually changed

	// Parsing a large zone file is the longest uninterruptible stretch on the
	// load path, so it is where a cancelled refresh would otherwise sit until
	// the file ran out. Checked every parseCancelCheckInterval records rather
	// than every record: ctx.Err() is cheap but not free, and a zone big enough
	// for the wait to matter is big enough that a few thousand records of
	// latency is not what anyone is waiting on.
	const parseCancelCheckInterval = 2048
	parsed := 0

	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		parsed++
		if parsed%parseCancelCheckInterval == 0 {
			if cerr := ctx.Err(); cerr != nil {
				return false, 0, fmt.Errorf("zone %s: parsing %s abandoned after %d records: %w",
					zd.ZoneName, filename, parsed, cerr)
			}
		}
		if Globals.Debug {
			//  zd.Logger.Printf("ReadZoneData: parsed RR: %s", rr.String())
		}
		// Collected, not returned at the first: the refusal after the parse
		// lists every doubled name (zone_parse_names.go).
		if doubled.Check(rr) {
			continue
		}
		firstSoaSeen = zd.SortFunc(rr, firstSoaSeen)

		if firstSoaSeen && !checkedForUnchanged {
			checkedForUnchanged = true
			apex, ok := zd.Data.Get(zd.ZoneName)
			if !ok || apex.RRtypes == nil {
				return false, 0, fmt.Errorf("zone %s: zonefile contains no records for the configured apex; parsed apexes: [%s] (likely wrong zonefile path or stale file content)", zd.ZoneName, strings.Join(zd.Data.Keys(), ", "))
			}
			soa := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRs[0].(*dns.SOA)
			zd.Logger.Printf("ParseZoneFromReader: %s: old incoming serial: %d new SOA serial: %d",
				zd.ZoneName, zd.IncomingSerial, soa.Serial)
			if soa.Serial == zd.IncomingSerial {
				if !force {
					zd.Logger.Printf("ParseZoneFromReader: %s: new SOA serial is the same as current. Reload not needed.", zd.ZoneName)
					return false, soa.Serial, nil
				}
				// force=true: parse the whole file anyway. For the zone-file
				// refresh path that is not "the operator forced it" but the
				// normal case -- whether the file changed is decided on its
				// content digest, which cannot be computed without parsing it.
				zd.Logger.Printf("ParseZoneFromReader: %s: new SOA serial is the same as the one last read; parsing the whole file anyway.", zd.ZoneName)
				serialChanged = false
			} else {
				// Serial changed - this indicates an actual update
				serialChanged = true
			}
		}
	}

	var err error

	if err = zp.Err(); err != nil {
		zd.Logger.Printf("ParseZoneFromReader: Zone %s: Error from ZoneParser: %v", zd.ZoneName, err)
		if filename != "" {
			return false, 0, formatZoneParseError(err, filename)
		}
		return false, 0, err
	}
	if err := doubled.Err(); err != nil {
		where := filename
		if where == "" {
			where = "zone data"
		}
		return false, 0, fmt.Errorf("zone %s: %s: %w", zd.ZoneName, where, err)
	}

	apex, ok := zd.Data.Get(zd.ZoneName)
	if !ok || apex.RRtypes == nil {
		return false, 0, fmt.Errorf("zone %s: zonefile contains no records for the configured apex; parsed apexes: [%s] (likely wrong zonefile path or stale file content)", zd.ZoneName, strings.Join(zd.Data.Keys(), ", "))
	}

	soa_rrset := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	var soa *dns.SOA
	if len(soa_rrset.RRs) > 0 {
		soa = soa_rrset.RRs[0].(*dns.SOA)
	} else {
		lgDns.Error("ParseZoneFromReader: SOA error", "zone", zd.ZoneName, "soa_rrset", soa_rrset)
		return false, 0, fmt.Errorf("ParseZoneFromReader: Zone %s: Error: SOA: %v", zd.ZoneName, soa_rrset)
	}

	zd.CurrentSerial = soa.Serial
	zd.IncomingSerial = soa.Serial
	// The journal anchors to the FILE, not to whatever the serial becomes
	// after load-time signing and republication. See ZoneData.fileSerial.
	zd.fileSerial = soa.Serial
	// The zone's record count, as parsed (zone_sizes.go): every record the
	// file holds, out-of-zone ones that SortFunc drops included. This is how a
	// secondary's copy adopted from disk at first bind is counted, and a
	// primary's file.
	zd.inRecords = countedRecords(int64(parsed))

	// And its ZONEMD digest, taken HERE for the same reason: this is the last
	// moment at which the in-memory zone is what the file says and nothing
	// else. Anything computed after load-time signing includes RRSIGs the file
	// never had, and would never match the file it is meant to identify.
	//
	// A failure is not fatal to the load. The digest is a detector; without it
	// the zone falls back to comparing serials, which is what it did before
	// this existed. Refusing to serve a zone because we could not fingerprint
	// it would be a poor trade.
	if digest, derr := zd.zoneDigestOfWorkingData(); derr != nil {
		lgDns.Warn("could not compute the zone file digest; file-change detection"+
			" falls back to the SOA serial for this load",
			"zone", zd.ZoneName, "error", derr)
	} else {
		zd.fileDigest = digest
	}

	// An SVCB RRset that mixes an AliasMode record with ServiceMode ones is
	// refused with the load of a zone this server authors: a client ignores
	// the ServiceMode records beside the alias (RFC 9460 section 2.4.1), so the
	// zone would serve records nobody uses, and the operator would not know.
	//
	// Not a secondary's. The RFC discourages the mix for the owner of a zone
	// and tells a recipient to cope with it, and a secondary serves what its
	// primary sent: the transfer in has no such check. Refusing the saved copy
	// here would lose the zone at a restart with the primary down, so it loads,
	// with a warning (#1110, as #1042 for the doubled suffix).
	for name, od := range zd.Data.Items() {
		if rs, ok := od.RRtypes.Get(dns.TypeSVCB); ok && svcbMixesModes(rs) {
			if zd.ZoneType != Secondary {
				return false, 0, fmt.Errorf("zone %s: %s: an SVCB RRset mixing AliasMode and ServiceMode records; a client ignores the ServiceMode ones (RFC 9460 section 2.4.1)", zd.ZoneName, name)
			}
			lgDns.Warn("zone load: an SVCB RRset mixing AliasMode and ServiceMode records, "+
				"as the primary sent it; a client ignores the ServiceMode ones (RFC 9460 section 2.4.1)",
				"zone", zd.ZoneName, "owner", name)
		}
	}
	// An RRset too large to serve, likewise: refused in a zone this server
	// authors, and warned about in a secondary's copy of its primary's.
	for _, big := range oversizeRRsets(zd.Data, zd.ZoneName) {
		if zd.ZoneType != Secondary {
			return false, 0, fmt.Errorf("zone %s: %s", zd.ZoneName, big)
		}
		lgDns.Warn("zone load: "+big+", as the primary sent it; full transfers of this zone will fail",
			"zone", zd.ZoneName)
	}
	// A transport signal the operator wrote is served as written; what a
	// resolver will read differently from what it says is warned about.
	for name, od := range zd.Data.Items() {
		if rs, ok := od.RRtypes.Get(dns.TypeSVCB); ok {
			for _, w := range svcbSignalWarnings(rs) {
				lgDns.Warn("zone load: transport signal: "+w, "zone", zd.ZoneName, "owner", name)
			}
		}
	}

	// Return true only if serial changed (indicates actual update)
	// If force=true but serial unchanged, return false (validated but no update)
	// This prevents unnecessary zone file writes on config reload when zone hasn't changed
	return serialChanged, soa.Serial, nil
}

// onceEach is rs with each record and signature once: a caller's RRset may
// merge sources that spell a record differently.
func onceEach(rs core.RRset) core.RRset {
	rs.RRs, rs.RRSIGs = once(rs.RRs), once(rs.RRSIGs)
	return rs
}

// once is a copy of rrs with each record once, the first copy kept. An RRset
// has a record once (RFC 2181 section 5), however the copies are spelled and
// whatever their TTLs: a second copy, dropped in a later version, would delete
// the record from a downstream that applies the difference.
//
// It runs under zd.mu in StageBatch, so a record is compared only with those
// whose RDATA folds to the same bytes, not with the whole set.
func once(rrs []dns.RR) []dns.RR {
	if len(rrs) < 2 {
		return append([]dns.RR(nil), rrs...)
	}
	var out []dns.RR
	seen := make(map[string][]dns.RR, len(rrs))
	for _, rr := range rrs {
		key := foldedRdata(rr)
		if containsRR(seen[key], rr) {
			continue
		}
		seen[key] = append(seen[key], rr)
		out = append(out, rr)
	}
	return out
}

// foldedRdata is rr's RDATA in wire form with the ASCII letters lower-cased.
// Records that core.IsDuplicate matches have the same. So may records that it
// tells apart: this picks whom to compare with and decides nothing.
func foldedRdata(rr dns.RR) string {
	u := new(dns.RFC3597)
	if u.ToRFC3597(rr) != nil {
		return ""
	}
	wire, _ := hex.DecodeString(u.Rdata)
	for i, c := range wire {
		if 'A' <= c && c <= 'Z' {
			wire[i] = c + 'a' - 'A'
		}
	}
	return string(wire)
}

func (zd *ZoneData) WriteTmpFile(lg *log.Logger) (string, error) {
	f, err := os.CreateTemp(viper.GetString("external.tmpdir"), fmt.Sprintf("%s*.zone", zd.ZoneName))
	if err != nil {
		return f.Name(), err
	}

	_, err = zd.WriteZoneToFile(f)
	if err != nil {
		return f.Name(), err
	}
	return f.Name(), nil
}

// WriteFile writes the zone and returns the filename. Callers that need the
// serial written -- WriteZone, to bound its delta drop -- use
// WriteFileWithSerial.
func (zd *ZoneData) WriteFile(filename string) (string, error) {
	fname, _, err := zd.WriteFileWithSerial(filename)
	return fname, err
}

// WriteFileWithSerial writes the zone out and reports the SOA serial it wrote.
//
// The write is staged in a temporary file in the same directory and renamed
// into place, and every step -- flush, sync, close, rename -- is checked. Both
// properties are load-bearing for Phase 2, not general tidiness.
//
// WriteZone treats a successful return here as "the file now contains
// everything the zone has" and DELETES the journal deltas up to that serial.
// The journal is the only replayable copy of those changes. So a write that
// half-succeeded and reported success would take the file AND the journal in
// one move: os.Create truncates first, and the buffered tail can fail to flush
// on a full or failing disk long after the early records landed. Returning the
// error keeps the journal, which is what makes the failure survivable.
//
// Staging and renaming closes the other half: a reader -- the next startup,
// most of all -- never sees a partially written zone file, because the name
// only ever points at a complete one. The directory fsync is what makes that
// rename outlive a power cut rather than merely a process crash.
func (zd *ZoneData) WriteFileWithSerial(filename string) (string, uint32, error) {
	fname := fmt.Sprintf("%s/%s", viper.GetString("external.filedir"), filename)

	dir := filepath.Dir(fname)
	tmp, err := os.CreateTemp(dir, filepath.Base(fname)+".tmp")
	if err != nil {
		return fname, 0, fmt.Errorf("creating a temporary file beside %s: %v", fname, err)
	}
	tmpname := tmp.Name()

	committed := false
	defer func() {
		if !committed {
			tmp.Close()
			os.Remove(tmpname)
		}
	}()

	// The signals of the pass's this write puts in the file stay in the
	// record until noteZoneFileWritten has followed it (holdSignalsWritten).
	snap, release := zd.holdSignalsWritten()
	defer release()
	wrote, err := zd.writeSnapshotToFile(tmp, snap)
	if err != nil {
		return fname, 0, err
	}
	if testHookZoneFileWriting != nil {
		testHookZoneFileWriting()
	}
	if err := tmp.Sync(); err != nil {
		return fname, 0, fmt.Errorf("syncing %s: %v", tmpname, err)
	}
	if err := tmp.Close(); err != nil {
		return fname, 0, fmt.Errorf("closing %s: %v", tmpname, err)
	}

	// os.CreateTemp makes the file 0600. Carry over the mode of the file being
	// replaced, so a zone file readable by a non-root process stays readable.
	mode := os.FileMode(0644)
	if fi, serr := os.Stat(fname); serr == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.Chmod(tmpname, mode); err != nil {
		return fname, 0, fmt.Errorf("setting mode on %s: %v", tmpname, err)
	}

	// The file holds what was written from here on, whether or not the sync
	// below succeeds: the record of what the transport signal pass stored
	// keeps the signal now in it, and until the rename is on disk the one
	// the file it replaced held too (noteZoneFileWritten). zoneFileMu keeps
	// that in the order of the renames.
	zd.zoneFileMu.Lock()
	if err := os.Rename(tmpname, fname); err != nil {
		zd.zoneFileMu.Unlock()
		return fname, 0, fmt.Errorf("renaming %s to %s: %v", tmpname, fname, err)
	}
	committed = true
	durable := false
	defer func() {
		zd.noteZoneFileWritten(snap, durable)
		zd.zoneFileMu.Unlock()
	}()
	if testHookZoneFileRenamed != nil {
		testHookZoneFileRenamed()
	}

	// Persist the rename itself, and FAIL if that cannot be done.
	//
	// Logging and returning success was the wrong call: WriteZone reads a
	// successful return as licence to delete the journal deltas, so a directory
	// entry that never reached disk leaves a power failure with the OLD zone
	// file and no journal -- the precise loss the staging and syncing above
	// exist to prevent, reached one step later. Reporting the write as
	// incomplete keeps the journal, which is what makes it survivable.
	d, derr := os.Open(dir)
	if derr != nil {
		return fname, 0, fmt.Errorf("opening %s to sync the rename: %v", dir, derr)
	}
	if serr := d.Sync(); serr != nil {
		d.Close()
		return fname, 0, fmt.Errorf("syncing %s after renaming %s into place: %v", dir, fname, serr)
	}
	if cerr := d.Close(); cerr != nil {
		return fname, 0, fmt.Errorf("closing %s after syncing: %v", dir, cerr)
	}

	durable = true
	return fname, wrote, nil
}

// WriteZoneToFile serialises the PUBLISHED snapshot and reports the SOA serial
// it wrote. That serial is what makes the delta drop in WriteZone exact: any
// journalled change whose ToSerial is not newer than it is, by definition,
// already in this file.
func (zd *ZoneData) WriteZoneToFile(f *os.File) (uint32, error) {
	return zd.writeSnapshotToFile(f, zd.publishedSnapshot())
}

// testHookZoneFileWriting, when set, runs in a write of the zone's own file
// after the snapshot is written to the temporary file and before it is
// renamed into place. Tests only.
var testHookZoneFileWriting func()

// testHookZoneFileRenamed, when set, runs in a write of the zone's own file
// after the file is renamed into place and before noteZoneFileWritten
// follows it. Tests only.
var testHookZoneFileRenamed func()

// writeSnapshotToFile is WriteZoneToFile for snap, a published snapshot. A
// caller that writes the zone's own file takes it from holdSignalsWritten,
// to tell the transport signal pass what the file now holds
// (noteZoneFileWritten) once the file is in place.
func (zd *ZoneData) writeSnapshotToFile(f *os.File, snap *zoneSnapshot) (uint32, error) {
	var err error
	var bytes, totalbytes int
	zonedata := ""

	writer := bufio.NewWriter(f)

	apex := getOwnerFrom(snap, zd.ZoneName)
	if apex == nil {
		lgDns.Error("WriteZoneToFile: failed to get zone apex", "zone", zd.ZoneName)
		return 0, fmt.Errorf("WriteZoneToFile: %s: no apex in published snapshot", zd.ZoneName)
	}
	soa := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)

	// The serial actually written. Reported to the caller so the delta drop in
	// WriteZone can be bound to this file's CONTENT rather than to a time
	// window. Reading a journal ceiling before the write leaves a gap in which
	// a publish lands in the file while its delta row survives the drop, and
	// that retained row then fails the chain check on the next load -- the same
	// false "the file has been edited or replaced" accusation, reached from the
	// other side.
	var wroteSerial uint32
	if len(soa.RRs) > 0 {
		if s, ok := soa.RRs[0].(*dns.SOA); ok {
			wroteSerial = s.Serial
		}
	}

	//	zonedata += soa.String() + "\n"
	count := 0
	//	var total_sent int

	// SOA
	zonedata += RRsetToString(&soa)
	count += len(soa.RRs) + len(soa.RRSIGs)

	// Rest of apex
	for _, rrt := range apex.RRtypes.Keys() {
		if rrt != dns.TypeSOA {
			rrset := apex.RRtypes.GetOnlyRRSet(rrt)
			zonedata += RRsetToString(&rrset)
			count += len(rrset.RRs) + len(rrset.RRSIGs)
		}
	}
	// The NSEC property is written like any other record. A secondary that
	// loads this file in the absence of its primary has no private key and
	// answers denial from the chain in the file, so leaving it out would hand
	// that secondary a signed zone it cannot prove anything with.
	zonedata += RRsetToString(&apex.NSEC)
	count += len(apex.NSEC.RRs) + len(apex.NSEC.RRSIGs)

	// Rest of zone
	names := make([]string, 0, len(snap.Data))
	for name := range snap.Data {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, owner := range names {
		if owner == zd.ZoneName {
			continue
		}
		omap := getOwnerFrom(snap, owner)
		if omap == nil {
			continue
		}
		zonedata += RRsetToString(&omap.NSEC)
		count += len(omap.NSEC.RRs) + len(omap.NSEC.RRSIGs)
		for _, rrt := range omap.RRtypes.Keys() {
			rrl := omap.RRtypes.GetOnlyRRSet(rrt)
			zonedata += RRsetToString(&rrl)
			count += len(rrl.RRs) + len(rrl.RRSIGs)

			if count >= 1000 {
				bytes, err = writer.WriteString(zonedata)
				if err != nil {
					return 0, err
				}
				totalbytes += bytes
				bytes = 0
				count = 0
			}
		}
	}

	// 	for _, rr := range zd.RRs {
	// 		zonedata += rr.String() + "\n"
	// 		rrcount++
	// 		if rrcount%1000 == 0 {
	// 			bytes, err = writer.WriteString(zonedata)
	// 			if err != nil {
	// 				return 0, nil, err
	// 			}
	// 			totalbytes += bytes
	// 			bytes = 0
	// 			zonedata = ""
	// 		}
	// 	}
	bytes, err = writer.WriteString(zonedata)
	if err != nil {
		return 0, err
	}
	totalbytes += bytes
	// Flush's error is the one that matters most and used to be discarded. Every
	// WriteString above only fills a buffer; the actual disk write happens here,
	// so a full or failing disk shows up at THIS call and nowhere earlier. The
	// old `return wroteSerial, err` returned the (nil) error from the last
	// WriteString instead, reporting a complete file to a caller that then
	// deleted the journal.
	if err := writer.Flush(); err != nil {
		return 0, fmt.Errorf("writing zone %s: %v", zd.ZoneName, err)
	}
	return wroteSerial, nil
}

func RRsetToString(rrset *core.RRset) string {
	var tmp string
	for _, rr := range rrset.RRs {
		tmp += rr.String() + "\n"
	}
	for _, rr := range rrset.RRSIGs {
		tmp += rr.String() + "\n"
	}
	return tmp
}

// InBailiwick reports whether a nameserver name lies inside zone.
//
// dns.IsSubDomain, not strings.HasSuffix: the latter compares bytes, so it is
// both case-sensitive and blind to label boundaries -- it calls
// ns.evilexample. in-bailiwick for example.
//
// NOTE: this has no callers. NSInBailiwick in scanner_csync.go is the live
// twin, fixed the same way in the delegation stage of this series, and
// BailiwickNS is a third spelling of the same predicate. The three should be
// one function.
func InBailiwick(zone string, ns *dns.NS) bool {
	return dns.IsSubDomain(zone, ns.Ns)
}

// formatZoneParseError extracts the line number from the parse error string
// and appends the offending line from the zone file for context.
//
// The line is read from the file the error names, which is not always
// filename: an error inside an $INCLUDEd file carries the include's path as its
// prefix ("<file>: dns: ... at line: L:C") and L counts lines in that file. The
// parser's error type exposes neither, so both come from its text. Quoting line
// L of the main file instead put an unrelated record under the error.
func formatZoneParseError(err error, filename string) error {
	errStr := err.Error()
	lineNum := 0
	if idx := strings.LastIndex(errStr, "at line: "); idx != -1 {
		numStr := errStr[idx+len("at line: "):]
		parts := strings.SplitN(numStr, ":", 2)
		if n, e := strconv.Atoi(parts[0]); e == nil {
			lineNum = n
		}
	}
	errFile := filename
	if idx := strings.Index(errStr, ": dns: "); idx > 0 {
		errFile = errStr[:idx]
	}
	if lineNum > 0 {
		if line, e := readLineFromFile(errFile, lineNum); e == nil {
			if errFile != filename {
				return fmt.Errorf("%w\n  %s line %d: %s", err, errFile, lineNum, line)
			}
			return fmt.Errorf("%w\n  line %d: %s", err, lineNum, line)
		}
	}
	return err
}

func readLineFromFile(filename string, lineNum int) (string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for i := 1; scanner.Scan(); i++ {
		if i == lineNum {
			return scanner.Text(), nil
		}
	}
	return "", fmt.Errorf("line %d not found", lineNum)
}
