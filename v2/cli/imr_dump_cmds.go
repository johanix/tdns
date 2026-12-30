package cli

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/ryanuber/columnize"
	"github.com/spf13/cobra"
	"zgo.at/acidtab"
)

var ImrDumpCmd = &cobra.Command{
	Use:   "dump",
	Short: "List records in the RRsetCache",
	// Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("Listing records in the RRsetCache\n")
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}

		// Collect and sort items by owner name, comparing labels from right to left
		items := []core.Tuple[string, cache.CachedRRset]{}
		for item := range Conf.Internal.RRsetCache.RRsets.IterBuffered() {
			items = append(items, item)
		}
		sort.Slice(items, func(i, j int) bool {
			return lessByReverseLabels(items[i].Val.Name, items[j].Val.Name)
		})
		for _, it := range items {
			PrintCacheItem(it, ".")
		}
	},
}

var dumpSuffixCmd = &cobra.Command{
	Use:   "suffix",
	Short: "Dump records with owner names ending in suffix from the RRsetCache",
	// Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}
		var suffix string

		if len(args) == 1 {
			suffix = dns.Fqdn(args[0])
		}
		fmt.Printf("Listing records in the RRsetCache with owner names ending in %q\n", suffix)

		// Collect and sort items by owner name (reverse label order)
		items := []core.Tuple[string, cache.CachedRRset]{}
		for item := range Conf.Internal.RRsetCache.RRsets.IterBuffered() {
			if suffix == "" || dns.IsSubDomain(suffix, item.Val.Name) {
				items = append(items, item)
			}
		}
		sort.Slice(items, func(i, j int) bool {
			return lessByReverseLabels(items[i].Val.Name, items[j].Val.Name)
		})
		for _, it := range items {
			PrintCacheItem(it, suffix)
		}
	},
}

var dumpServersCmd = newDumpServersCmd()

func newDumpServersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "servers",
		Short: "List servers in the RecursorCache",
		Run:   runDumpServers,
	}
}

func runDumpServers(cmd *cobra.Command, args []string) {
	fmt.Printf("Listing servers in the RecursorCache\n")
	if Conf.Internal.RRsetCache == nil {
		fmt.Println("RecursorCache is nil")
		return
	}

	// The addresses of each zone's servers, as host:port; "auth-servers"
	// shows the servers themselves.
	for item := range Conf.Internal.RRsetCache.ServerMap.IterBuffered() {
		serverMap, ok := Conf.Internal.RRsetCache.ServerMapCopy(item.Key)
		if !ok {
			continue // removed between the iteration and the copy
		}
		var servers []string
		for _, server := range serverMap {
			for _, addr := range server.GetAddrs() {
				if _, _, err := net.SplitHostPort(addr); err != nil {
					addr = net.JoinHostPort(addr, "53")
				}
				servers = append(servers, addr)
			}
		}
		sort.Strings(servers)
		fmt.Printf("\nZone: %s\n", item.Key)
		fmt.Printf("Servers: %v\n", servers)
	}
}

var dumpAuthServersCmd = &cobra.Command{
	Use:   "auth-servers",
	Short: "List auth servers in the RecursorCache",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("Listing auth servers in the RecursorCache\n")
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RecursorCache is nil")
			return
		}

		// Get all keys from the concurrent map
		for item := range Conf.Internal.RRsetCache.ServerMap.IterBuffered() {
			// Copy, like the sibling dumps: ranging over the map the cache
			// owns is the footgun #345 is about, even where it is read-only.
			serverMap, ok := Conf.Internal.RRsetCache.ServerMapCopy(item.Key)
			if !ok {
				continue // removed between the iteration and the copy
			}
			fmt.Printf("\nZone: %s\n", item.Key)
			lines := []string{"Server | Source | Addresses | Transports | Connection"}
			var names []string
			for name := range serverMap {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				server := serverMap[name]
				addrs := formatList(server.GetAddrs())
				src := server.GetSrc()
				if src == "" {
					src = "-"
				}
				// One snapshot of the signal for the whole entry
				// (printServerSignal).
				sig := server.Signal()
				transports := formatTransportWeights(sig)
				conn := server.ConnectionMode().String()
				lines = append(lines, fmt.Sprintf("%s | %s | %s | %s | %s", name, src, addrs, transports, conn))
				if tdns.Globals.Verbose {
					fmt.Printf("  Server: %s\n", name)
					fmt.Printf("    Source: %s\n", src)
					fmt.Printf("    Addresses: %s\n", addrs)
					printServerSignal(server, sig)
					fmt.Printf("    Connection mode: %s\n", conn)
					if len(server.TransportSignal) > 0 {
						fmt.Printf("    Transport signal (raw): %s\n", server.TransportSignal)
					}
					// Show transport usage counters
					if counters := formatTransportCounters(server); counters != "" {
						fmt.Printf("    Transport usage: %s\n", counters)
					}
					if tlsaSnapshot := Conf.Internal.RRsetCache.SnapshotTLSAForServer(server.Name); len(tlsaSnapshot) > 0 {
						fmt.Printf("    TLSA records:\n")
						var owners []string
						for owner := range tlsaSnapshot {
							owners = append(owners, owner)
						}
						sort.Strings(owners)
						for _, owner := range owners {
							rec := tlsaSnapshot[owner]
							if rec == nil {
								fmt.Printf("      %s (no TLSA record)\n", owner)
								continue
							}
							stateStr := validationStateString(rec.State)
							fmt.Printf("      %s (state: %s)\n", owner, stateStr)
							if rec.RRset != nil {
								for _, rr := range rec.RRset.RRs {
									fmt.Printf("        %s\n", rr.String())
								}
							}
						}
					}
				}
			}
			fmt.Println(columnize.SimpleFormat(lines))
		}
	},
}

var dumpAuthServersErrorsCmd = &cobra.Command{
	Use:   "errors",
	Short: "List auth servers with connection issues (addresses in backoff)",
	Run: func(cmd *cobra.Command, args []string) {
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}

		now := time.Now()
		hasErrors := false
		var lines []string

		list := func(nsname string, server *cache.AuthServer) {
			// Get snapshot of (address, transport) tuples in backoff
			backoffs := server.SnapshotAddressBackoffs(now)
			if len(backoffs) > 0 {
				hasErrors = true
				keys := make([]cache.AddrXport, 0, len(backoffs))
				for k := range backoffs {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool {
					if keys[i].Addr != keys[j].Addr {
						return keys[i].Addr < keys[j].Addr
					}
					if keys[i].Port != keys[j].Port {
						return keys[i].Port < keys[j].Port
					}
					return keys[i].Transport < keys[j].Transport
				})

				for _, k := range keys {
					backoff := backoffs[k]
					timeUntilRetry := backoff.NextTry.Sub(now)
					if timeUntilRetry < 0 {
						timeUntilRetry = 0
					}
					failures := "0"
					if backoff.FailureCount > 0 {
						failures = fmt.Sprintf("%d", backoff.FailureCount)
					}
					errorMsg := "-"
					if backoff.LastError != "" {
						errorMsg = backoff.LastError
					}
					line := fmt.Sprintf("%s | %s | %s | retry in %s | %s | %s", nsname, k.HostPort(), core.TransportToString[k.Transport], formatDuration(timeUntilRetry), failures, errorMsg)
					lines = append(lines, line)
				}
			}
		}
		// Traverse AuthServerMap to find servers with backoff issues
		for item := range Conf.Internal.RRsetCache.AuthServerMap.IterBuffered() {
			list(item.Key, item.Val)
		}
		// The redirect targets' own instances, where the backoff of an
		// attempt a transport signal sent to a target is kept.
		if imr := tdns.Globals.Imr(); imr != nil {
			for _, server := range imr.RedirectTargetServers() {
				list(server.Name+" (target)", server)
			}
		}

		if !hasErrors {
			fmt.Println("No auth servers with connection issues found.")
			return
		}

		fmt.Println("Nameserver | Address | Transport | Backoff Time | Failures | Error")
		fmt.Println(strings.Repeat("-", 80))
		for _, line := range lines {
			fmt.Println(line)
		}
	},
}

var dumpZonesCmd = &cobra.Command{
	Use:   "zones",
	Short: "List all zones in the ZoneMap with their secure delegation status",
	Run: func(cmd *cobra.Command, args []string) {
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}

		// Collect all zones from ZoneMap
		zones := []core.Tuple[string, *cache.Zone]{}
		for item := range Conf.Internal.RRsetCache.ZoneMap.IterBuffered() {
			zones = append(zones, item)
		}

		// Sort zones by name (reverse label order)
		sort.Slice(zones, func(i, j int) bool {
			return lessByReverseLabels(zones[i].Key, zones[j].Key)
		})

		// Use acidtab for right-aligned zone names
		t := acidtab.New("Zone", "Status")
		t.AlignCol(0, acidtab.Right)
		t.AlignCol(1, acidtab.Right)
		for _, item := range zones {
			zone := item.Val
			secureStatus := validationStateString(zone.GetState())
			t.Row(item.Key, secureStatus)
		}
		fmt.Println(t.String())
	},
}

var dumpZoneCmd = &cobra.Command{
	Use:   "zone",
	Short: "Zone-specific dumps",
}

var dumpZoneBackoffsCmd = &cobra.Command{
	Use:   "backoffs [zone]",
	Short: "Show zone-scoped lame-delegation backoffs (per zone, per address)",
	Long: `List addresses currently in backoff per zone. These are recorded
when a server returns REFUSED / NOTAUTH / SERVFAIL / NOTIMP for a
specific zone (i.e. likely lame delegation). Distinct from the
server-wide backoffs shown by "auth-servers errors".

With no zone argument: dumps every zone that has any backoffs.
With a zone argument: dumps just that zone.`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}
		var filter string
		if len(args) == 1 {
			filter = dns.Fqdn(args[0])
		}

		now := time.Now()
		type zoneEntry struct {
			zoneName string
			zone     *cache.Zone
			backoffs map[cache.AddrXport]*cache.AddressBackoff
		}
		var entries []zoneEntry
		for item := range Conf.Internal.RRsetCache.ZoneMap.IterBuffered() {
			// ZoneMap yields folded keys since the cache became a NameMap, so
			// comparing to the filter as typed returned an empty dump for a
			// mixed-case zone argument. Through the shared selector, like the
			// API handler and the transport-stats filter: this was the third
			// copy of one predicate, which is how the other two drifted.
			if !tdns.ZoneMatchesSelector(item.Key, filter, "") {
				continue
			}
			b := item.Val.SnapshotAddressBackoffs(now)
			if len(b) == 0 {
				continue
			}
			entries = append(entries, zoneEntry{zoneName: item.Key, zone: item.Val, backoffs: b})
		}

		if len(entries) == 0 {
			if filter != "" {
				fmt.Printf("No zone-scoped backoffs for %s\n", filter)
			} else {
				fmt.Println("No zone-scoped backoffs recorded.")
			}
			return
		}
		sort.Slice(entries, func(i, j int) bool {
			return lessByReverseLabels(entries[i].zoneName, entries[j].zoneName)
		})
		fmt.Println("Zone | Address | Transport | Backoff Time | Failures | Error")
		fmt.Println(strings.Repeat("-", 80))
		for _, e := range entries {
			keys := make([]cache.AddrXport, 0, len(e.backoffs))
			for k := range e.backoffs {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				if keys[i].Addr != keys[j].Addr {
					return keys[i].Addr < keys[j].Addr
				}
				if keys[i].Port != keys[j].Port {
					return keys[i].Port < keys[j].Port
				}
				return keys[i].Transport < keys[j].Transport
			})
			for _, k := range keys {
				b := e.backoffs[k]
				remaining := b.NextTry.Sub(now)
				if remaining < 0 {
					remaining = 0
				}
				errMsg := "-"
				if b.LastError != "" {
					errMsg = b.LastError
				}
				fmt.Printf("%s | %s | %s | retry in %s | %d | %s\n",
					e.zoneName, k.HostPort(), core.TransportToString[k.Transport], formatDuration(remaining), b.FailureCount, errMsg)
			}
		}
	},
}

var dumpTuningCmd = &cobra.Command{
	Use:   "tuning",
	Short: "Show effective IMR tuning values (backoff policy, family, discovery, etc.)",
	Run: func(cmd *cobra.Command, args []string) {
		p := cache.GetBackoffPolicy()
		t := Conf.Imr.Tuning
		fmt.Println("Backoff policy (effective):")
		fmt.Printf("  first-failure   : %s\n", p.FirstFailure)
		fmt.Printf("  max-failure     : %s\n", p.MaxFailure)
		fmt.Printf("  multiplier      : %.2f\n", p.Multiplier)
		fmt.Printf("  jitter-fraction : %.2f\n", p.JitterFraction)
		fmt.Printf("  routing-failure : %s\n", p.RoutingFailure)
		fmt.Printf("  lame-delegation : %s\n", p.LameDelegation)
		fmt.Println()
		fmt.Println("Address-family tracker:")
		fmt.Printf("  window-duration   : %s\n", t.AddressFamily.WindowDuration)
		fmt.Printf("  failure-threshold : %d\n", t.AddressFamily.FailureThreshold)
		fmt.Printf("  suspect-duration  : %s\n", t.AddressFamily.SuspectDuration)
		fmt.Printf("  probe-interval    : %s\n", t.AddressFamily.ProbeInterval)
		fmt.Println()
		fmt.Println("Discovery state machine:")
		fmt.Printf("  retry-after-failure : %s\n", t.Discovery.RetryAfterFailure)
		fmt.Printf("  max-failures        : %d\n", t.Discovery.MaxFailures)
		fmt.Printf("  strict-wait         : %s\n", t.Discovery.StrictWait)
		fmt.Println()
		fmt.Printf("Per-query budget   : %s\n", t.QueryBudget)
		upgradeStr := "true (legacy default)"
		if t.UpgradeIndirectCacheHits != nil {
			if *t.UpgradeIndirectCacheHits {
				upgradeStr = "true (explicit)"
			} else {
				upgradeStr = "false (explicit) -- indirect cache hits returned without re-query"
			}
		}
		fmt.Printf("Upgrade indirect cache hits: %s\n", upgradeStr)
		fmt.Println()
		if Conf.Internal.RRsetCache != nil {
			entries, size, limit := Conf.Internal.RRsetCache.CacheUse()
			fmt.Printf("Cache size (MB)    : %d, of which %d used by %d entries\n\n", limit>>20, size>>20, entries)
		}
		fmt.Println("Cache TTL bounds (seconds):")
		fmt.Printf("  cache-max-ttl : %d\n", t.CacheMaxTTL)
		fmt.Printf("  cache-min-ttl : %d\n", t.CacheMinTTL)
		fmt.Println()
		fmt.Printf("Zone state recheck : %s\n", t.ZoneStateRecheck)
	},
}

var dumpDiscoveryCmd = &cobra.Command{
	Use:   "discovery",
	Short: "Show live IMR discovery state (transport-signal and TLSA per owner)",
	Long: `List the current state of each owner the IMR has attempted to
discover side-channel info for: SVCB/TSYNC transport signals and
TLSA pin records. Discovery is opportunistic; this shows what's
been tried, what succeeded, and which owners are in cooldown after
repeated failures.`,
	Run: func(cmd *cobra.Command, args []string) {
		imr := tdns.Globals.Imr()
		if imr == nil {
			fmt.Println("IMR engine not initialised")
			return
		}
		now := time.Now()
		printTracker := func(label string, snap map[string]cache.DiscoveryState) {
			fmt.Printf("%s:\n", label)
			if len(snap) == 0 {
				fmt.Println("  (no entries)")
				fmt.Println()
				return
			}
			owners := make([]string, 0, len(snap))
			for o := range snap {
				owners = append(owners, o)
			}
			sort.Strings(owners)
			fmt.Println("  Owner | Status | Attempts | Last Attempt | Next Attempt | Last Error")
			fmt.Println("  " + strings.Repeat("-", 90))
			for _, o := range owners {
				s := snap[o]
				next := "-"
				if !s.NextAttemptAt.IsZero() {
					rem := s.NextAttemptAt.Sub(now)
					if rem < 0 {
						rem = 0
					}
					next = formatDuration(rem)
				}
				last := "-"
				if !s.LastAttemptAt.IsZero() {
					last = formatDuration(now.Sub(s.LastAttemptAt)) + " ago"
				}
				errMsg := "-"
				if s.LastError != "" {
					errMsg = s.LastError
				}
				fmt.Printf("  %s | %s | %d | %s | %s | %s\n",
					o, cache.DiscoveryStatusToString[s.Status],
					s.AttemptCount, last, next, errMsg)
			}
			fmt.Println()
		}
		printTracker("Transport-signal discovery", imr.TransportSignalDiscovery.Snapshot())
		printTracker("TLSA discovery", imr.TLSADiscovery.Snapshot())
	},
}

var dumpZoneServersCmd = &cobra.Command{
	Use:   "servers [zone]",
	Short: "List auth servers for a specific zone (verbose)",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if len(args) == 0 {
			fmt.Println("Error: zone name is required.")
			_ = cmd.Usage()
			return
		}
		zone := dns.Fqdn(args[0])
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RecursorCache is nil")
			return
		}
		// Copy, not the stored map: this dump runs in-process with the
		// resolver, and ranging over a map the cache owns is one refactor
		// away from being a concurrent map read/write (#345).
		serverMap, ok := Conf.Internal.RRsetCache.ServerMapCopy(zone)
		if !ok || len(serverMap) == 0 {
			fmt.Printf("No auth servers known for zone %s\n", zone)
			return
		}
		names := make([]string, 0, len(serverMap))
		for name := range serverMap {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			server := serverMap[cache.ServerKey(name)]
			printAuthServerVerbose(name, server)
		}
	},
}

var dumpKeysCmd = newDumpKeysCmd()

func newDumpKeysCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "keys",
		Short: "List keys in the RecursorCache",
		Run:   runDumpKeys,
	}
}

func runDumpKeys(cmd *cobra.Command, args []string) {
	fmt.Printf("Listing keys in the RecursorCache\n")
	if Conf.Internal.RRsetCache == nil {
		fmt.Println("RecursorCache is nil")
		return
	}

	fmt.Printf("%v\n", Conf.Internal.RRsetCache.RRsets.Keys())
}

// dumpDnskeysCmd dumps DNSKEYs (from DnskeyCache) and DS RRsets (from RRsetCache) with validation status
var dumpDnskeysCmd = &cobra.Command{
	Use:   "dnskeys",
	Short: "Dump DNSKEY trust anchors and cached DS RRsets with validation status",
	Run: func(cmd *cobra.Command, args []string) {
		// Combined, sorted-by-owner (reverse labels): DS (first) then DNSKEYs
		type dnskeyView struct {
			name  string
			keyid uint16
			// validated   bool
			// trusted     bool
			trustanchor bool
			expires     string
			protocol    uint8
			alg         uint8
			flags       uint16
			pub         string
		}
		type dsView struct {
			state   cache.ValidationState
			expires string
			rrs     []string
			sigs    []string
		}
		type ownerView struct {
			ds     *dsView
			dnskey []dnskeyView
		}
		owners := map[string]*ownerView{}

		// DNSKEY trust anchors
		keys := cache.DnskeyCache.Map.Keys()
		for _, k := range keys {
			val, ok := cache.DnskeyCache.Map.Get(k)
			if !ok {
				continue
			}
			ov := owners[val.Name]
			if ov == nil {
				ov = &ownerView{}
				owners[val.Name] = ov
			}
			ov.dnskey = append(ov.dnskey, dnskeyView{
				name:  val.Name,
				keyid: val.Keyid,
				// trusted:     val.Trusted,
				trustanchor: val.TrustAnchor,
				expires:     tdns.TtlPrint(val.Expiration),
				alg:         val.Dnskey.Algorithm,
				protocol:    val.Dnskey.Protocol,
				flags:       val.Dnskey.Flags,
				pub:         truncateKey(val.Dnskey.PublicKey, 15),
			})
		}
		// DS RRsets
		if Conf.Internal.RRsetCache == nil {
			fmt.Println("RRsetCache is nil")
			return
		}
		for item := range Conf.Internal.RRsetCache.RRsets.IterBuffered() {
			parts := strings.Split(item.Key, "::")
			if len(parts) != 2 {
				continue
			}
			rrtypeNum, err := strconv.Atoi(parts[1])
			if err != nil || uint16(rrtypeNum) != dns.TypeDS {
				continue
			}
			val := item.Val
			ov := owners[parts[0]]
			if ov == nil {
				ov = &ownerView{}
				owners[parts[0]] = ov
			}
			dsv := &dsView{
				state:   val.State,
				expires: tdns.TtlPrint(val.Expiration),
			}
			if val.RRset != nil {
				// sort DS lines by key tag
				type dsLine struct {
					s string
					k int
				}
				var lines []dsLine
				for _, rr := range val.RRset.RRs {
					if d, ok := rr.(*dns.DS); ok {
						lines = append(lines, dsLine{s: rr.String(), k: int(d.KeyTag)})
					} else {
						lines = append(lines, dsLine{s: rr.String(), k: 0})
					}
				}
				sort.Slice(lines, func(i, j int) bool {
					return lines[i].k < lines[j].k || (lines[i].k == lines[j].k && lines[i].s < lines[j].s)
				})
				for _, ln := range lines {
					dsv.rrs = append(dsv.rrs, ln.s)
				}
				for _, s := range val.RRset.RRSIGs {
					dsv.sigs = append(dsv.sigs, s.String())
				}
			}
			ov.ds = dsv
		}

		// Sort owners by reverse-label
		var ownerKeys []string
		for o := range owners {
			ownerKeys = append(ownerKeys, o)
		}
		sort.Slice(ownerKeys, func(i, j int) bool { return lessByReverseLabels(ownerKeys[i], ownerKeys[j]) })
		if len(ownerKeys) == 0 {
			fmt.Printf("(no DS/DNSKEY data)\n")
			return
		}
		for _, owner := range ownerKeys {
			ov := owners[owner]
			// DS first
			if ov.ds != nil {
				// Include signer name and keyid in header if present in cached RRset
				var signerInfo string
				var stateStr string
				if Conf.Internal.RRsetCache != nil {
					if c := Conf.Internal.RRsetCache.Get(owner, dns.TypeDS); c != nil {
						stateStr = validationStateString(c.State)
						if c.RRset != nil && len(c.RRset.RRSIGs) > 0 {
							if s, ok := c.RRset.RRSIGs[0].(*dns.RRSIG); ok {
								signerInfo = fmt.Sprintf(", signer: %s keyid: %d", s.SignerName, s.KeyTag)
							}
						}
					}
				}
				if stateStr == "" {
					stateStr = "none"
				}
				// Get transport from cached DS RRset if available
				transportStr := "unknown"
				if Conf.Internal.RRsetCache != nil {
					if c := Conf.Internal.RRsetCache.Get(owner, dns.TypeDS); c != nil {
						transportStr = formatTransport(c.Transport)
					}
				}
				fmt.Printf("\n%s DS (state: %s%s, transport: %s, TTL: %s)\n", owner, stateStr, signerInfo, transportStr, ov.ds.expires)
				for _, s := range ov.ds.rrs {
					fmt.Printf("  %s\n", maskDsLine(s))
				}
				// for range ov.ds.sigs {
				//	fmt.Printf("  [sig]\n")
				//}
			}
			// DNSKEYs next, sorted by keyid
			if len(ov.dnskey) > 0 {
				sort.Slice(ov.dnskey, func(i, j int) bool { return ov.dnskey[i].keyid < ov.dnskey[j].keyid })
				// Try to fetch DNSKEY RRset from cache to get RRset-level validated + TTL
				var rrsetState cache.ValidationState
				var rrsetTTL string = "-"
				var signerInfo string
				var stateStr string
				if Conf.Internal.RRsetCache != nil {
					if c := Conf.Internal.RRsetCache.Get(owner, dns.TypeDNSKEY); c != nil {
						rrsetState = c.State
						rrsetTTL = tdns.TtlPrint(c.Expiration)
						stateStr = validationStateString(c.State)
						if rrsetState == cache.ValidationStateSecure && c.RRset != nil && len(c.RRset.RRSIGs) > 0 {
							if s, ok := c.RRset.RRSIGs[0].(*dns.RRSIG); ok {
								signerInfo = fmt.Sprintf(", signer: %s keyid: %d", s.SignerName, s.KeyTag)
							}
						}
					}
				}

				// Get transport from cached DNSKEY RRset
				transportStr := "unknown"
				if Conf.Internal.RRsetCache != nil {
					if c := Conf.Internal.RRsetCache.Get(owner, dns.TypeDNSKEY); c != nil {
						transportStr = formatTransport(c.Transport)
					}
				}
				fmt.Printf("\n%s DNSKEY (state: %s%s, transport: %s, TTL: %s)\n", owner, stateStr, signerInfo, transportStr, rrsetTTL)
				lines := []string{"KeyID | Flags | TTL | Details"}
				for _, v := range ov.dnskey {
					ta := ""
					if v.trustanchor {
						ta = "trust anchor"
					}
					detail := fmt.Sprintf("%s DNSKEY %d %d %d %s", v.name, v.flags, v.protocol, v.alg, formatKeySnippet(v.pub))
					lines = append(lines, fmt.Sprintf("%d | %s | %s | %s", v.keyid, ta, v.expires, detail))
				}
				fmt.Println(columnize.SimpleFormat(lines))
				// for range ov.dnskey {
				//	fmt.Printf("  [sig]\n")
				//}
			}
		}
	},
}

func formatList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	return fmt.Sprintf("[%s]", strings.Join(items, " "))
}

// signalWeightOrder is the order a server's weights are shown in, the
// cleartext ones by their oots tokens (core.TransportToSignalToken): udp
// (TransportDo53) and tcp (TransportDo53TCP), apart.
var signalWeightOrder = []core.Transport{core.TransportDoQ, core.TransportDoT, core.TransportDoH, core.TransportDo53, core.TransportDo53TCP}

// formatTransportWeights renders the weights of sig, one snapshot of a
// server's signal (AuthServer.Signal).
func formatTransportWeights(sig *cache.ServerSignal) string {
	if len(sig.Weights) > 0 {
		var parts []string
		for _, t := range signalWeightOrder {
			if w, ok := sig.Weights[t]; ok && w > 0 {
				parts = append(parts, fmt.Sprintf("%s:%d", core.TransportToSignalToken[t], w))
			}
		}
		if len(parts) > 0 {
			return fmt.Sprintf("[%s]", strings.Join(parts, " "))
		}
	}
	if len(sig.Transports) > 0 {
		var parts []string
		for _, t := range sig.Transports {
			name := core.TransportToString[t]
			if name == "" {
				continue
			}
			parts = append(parts, fmt.Sprintf("%s:100", name))
		}
		if len(parts) > 0 {
			return fmt.Sprintf("[%s]", strings.Join(parts, " "))
		}
	}
	return "[]"
}

// formatTransport formats a transport value for display.
// Returns the transport name (doq, dot, doh, do53) or "unknown" if invalid.
func formatTransport(t core.Transport) string {
	if t == 0 {
		return "unknown"
	}
	if name, ok := core.TransportToString[t]; ok {
		return name
	}
	return "unknown"
}

// transportDisplayOrder is the canonical order for rendering per-transport
// counters. It includes Do53TCP — both the proactive force-TCP path and the
// TC=1 truncation upgrade land there — which the earlier renderers dropped,
// silently undercounting the totals.
var transportDisplayOrder = []core.Transport{
	core.TransportDo53, core.TransportDo53TCP,
	core.TransportDoT, core.TransportDoH, core.TransportDoQ,
}

// formatTransportCountMap renders a per-transport count map in canonical order
// (including do53-tcp), non-zero entries only, with a complete total.
func formatTransportCountMap(m map[core.Transport]uint64) string {
	if len(m) == 0 {
		return "none"
	}
	var parts []string
	var total uint64
	for _, t := range transportDisplayOrder {
		if c := m[t]; c > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", core.TransportToString[t], c))
			total += c
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return fmt.Sprintf("%s (total: %d)", strings.Join(parts, " "), total)
}

// formatTransportStats renders the full per-server transport-usage matrix:
// attempted / used / failed counts (all transports, incl. do53-tcp) and the
// TC=1 truncation count. Shared by the interactive REPL dump and the
// `tdns-cli imr stats transport-stats` command so the two cannot drift.
//
// Note: the DNS-truncation (large-response) signal is the `truncated` count,
// NOT `used[do53-tcp]` — the latter also includes proactive force-TCP and
// UDP-transient-error retries.
func formatTransportStats(ts cache.TransportStats) string {
	return fmt.Sprintf("attempted=[%s] used=[%s] failed=[%s] truncated=%d",
		formatTransportCountMap(ts.Attempted),
		formatTransportCountMap(ts.Used),
		formatTransportCountMap(ts.Failed),
		ts.Truncated)
}

// formatTransportCounters renders a server's transport-usage stats for display.
func formatTransportCounters(server *cache.AuthServer) string {
	if server == nil {
		return ""
	}
	return formatTransportStats(server.SnapshotTransportStats())
}

// If the state has no known mapping, it returns "[unset]".
func validationStateString(state cache.ValidationState) string {
	if s := cache.ValidationStateToString[state]; s != "" {
		return s
	}
	return "[unset]"
}

// printServerSignal prints what sig, one snapshot of server's signal
// (AuthServer.Signal), says in a verbose server entry: its transports'
// names and weights, the ports and targets it assigned, and the state of the
// RRsets it was read from. Every line is read from the one snapshot, so a
// signal installed while the entry is printed cannot pair the weights of one
// signal with the transports of another.
func printServerSignal(server *cache.AuthServer, sig *cache.ServerSignal) {
	fmt.Printf("    ALPN: %s\n", formatList(sig.Alpn))
	fmt.Printf("    Transports: %s\n", formatTransportWeights(sig))
	if ports := formatAuthServerPorts(sig); ports != "" {
		fmt.Printf("    Signal ports: %s\n", ports)
	}
	if state := formatSignalValidation(sig); state != "" {
		fmt.Printf("    Signal validation: %s\n", state)
	}
	printSignalEndpoints(server, sig)
}

// printSignalEndpoints prints the transports sig, a validated signal, sent
// to another host (formatSignalTargets), and the signal records with a
// target that server ignored for want of a Secure path, when there are any.
func printSignalEndpoints(server *cache.AuthServer, sig *cache.ServerSignal) {
	if targets := formatSignalTargets(sig); targets != "" {
		fmt.Printf("    Signal targets: %s\n", targets)
	}
	if st := server.SnapshotTransportStats(); st.IgnoredRedirects > 0 {
		fmt.Printf("    Redirects ignored (not validated): %d\n", st.IgnoredRedirects)
	}
}

// formatSignalTargets renders each transport sig sent to another host as
// "dot=dot-ns.example.:1234", in transport order. Empty when none is.
func formatSignalTargets(sig *cache.ServerSignal) string {
	eps := sig.Endpoints
	var parts []string
	for _, t := range []core.Transport{core.TransportDo53, core.TransportDo53TCP, core.TransportDoT, core.TransportDoQ, core.TransportDoH} {
		if ep, ok := eps[t]; ok && ep.Target != "" {
			parts = append(parts, core.TransportToSignalToken[t]+"="+ep.String())
		}
	}
	return strings.Join(parts, " ")
}

// formatSignalValidation renders where sig, a server's signal, arrived and
// the validation state of the RRsets it was read from: the whole path's
// state, then each RRset's, as in "secure (via referral: _dns.ns.example.
// secure)". Empty when the signal did not come from an SVCB RRset (none, a
// TSYNC, a stub's configuration, an operator's override).
func formatSignalValidation(sig *cache.ServerSignal) string {
	rec := sig.Received
	if rec == nil || rec.Via == "" {
		return ""
	}
	return fmt.Sprintf("%s (via %s: %s)", cache.SignalStateString(rec.PathState()), rec.Via, cache.FormatSignalPath(rec.Path))
}

// formatAuthServerPorts renders the non-default ports sig, a server's
// signal, assigned at the server's own name, in transport order. Empty when
// every transport keeps its usual port there. A port at another host is
// shown with that host (formatSignalTargets).
func formatAuthServerPorts(sig *cache.ServerSignal) string {
	ports := map[core.Transport]uint16{}
	for t, ep := range sig.Endpoints {
		if ep.Target == "" && ep.Port != 0 {
			ports[t] = ep.Port
		}
	}
	if len(ports) == 0 {
		return ""
	}
	order := []core.Transport{core.TransportDo53, core.TransportDo53TCP, core.TransportDoT, core.TransportDoQ, core.TransportDoH}
	var parts []string
	seen := map[core.Transport]bool{}
	for _, t := range order {
		if p := ports[t]; p != 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", core.TransportToSignalToken[t], p))
			seen[t] = true
		}
	}
	var rest []string
	for t, p := range ports {
		if seen[t] || p == 0 {
			continue
		}
		rest = append(rest, fmt.Sprintf("%s:%d", formatTransport(t), p))
	}
	sort.Strings(rest)
	return strings.Join(append(parts, rest...), " ")
}

// printAuthServerVerbose prints detailed information about the given auth server.
// It emits the server name, source, addresses, ALPN values, transport weights or transports,
// connection mode, transport counters, and an optional raw transport signal. If TLSA records are available it
// lists each owner with validation state, TTL, expiration and the associated RRs and RRSIG count;
// otherwise it prints that no TLSA records are present.
func printAuthServerVerbose(name string, server *cache.AuthServer) {
	fmt.Printf("  Server: %s\n", name)
	fmt.Printf("    Source: %s\n", server.GetSrc())
	fmt.Printf("    Addresses: %s\n", formatList(server.GetAddrs()))
	printServerSignal(server, server.Signal())
	fmt.Printf("    Connection mode: %s\n", server.ConnectionMode().String())
	if len(server.TransportSignal) > 0 {
		fmt.Printf("    Transport signal (raw): %s\n", server.TransportSignal)
	}
	// Show transport usage counters
	if counters := formatTransportCounters(server); counters != "" {
		fmt.Printf("    Transport usage: %s\n", counters)
	}
	if tlsaSnapshot := Conf.Internal.RRsetCache.SnapshotTLSAForServer(server.Name); len(tlsaSnapshot) > 0 {
		fmt.Printf("    TLSA records:\n")
		var owners []string
		for owner := range tlsaSnapshot {
			owners = append(owners, owner)
		}
		sort.Strings(owners)
		for _, owner := range owners {
			rec := tlsaSnapshot[owner]
			if rec == nil {
				fmt.Printf("      %s (no TLSA record)\n", owner)
				continue
			}
			stateStr := validationStateString(rec.State)
			ttlStr := "-"
			expires := "-"
			if rec.RRset != nil && len(rec.RRset.RRs) > 0 {
				ttlStr = fmt.Sprintf("%d", rec.RRset.RRs[0].Header().Ttl)
			}
			if !rec.Expiration.IsZero() {
				expires = tdns.TtlPrint(rec.Expiration)
			}
			fmt.Printf("      %s (state: %s, TTL: %s, Expires: %s)\n", owner, stateStr, ttlStr, expires)
			if rec.RRset != nil {
				for _, rr := range rec.RRset.RRs {
					fmt.Printf("        %s\n", rr.String())
				}
				if len(rec.RRset.RRSIGs) > 0 {
					fmt.Printf("        [%d RRSIGs]\n", len(rec.RRset.RRSIGs))
				}
			}
		}
	} else {
		fmt.Printf("      No TLSA records\n")
	}
}

// func dnskeyFlagList(validated, trusted, trustanchor bool) string {
//	var flags []string
//	if validated {
//		flags = append(flags, "validated")
//	}
//	if trusted {
//		flags = append(flags, "trusted")
//	}
//	if trustanchor {
//		flags = append(flags, "trust anchor")
//	}
//	if len(flags) == 0 {
//		flags = append(flags, "-")
//	}
//	return fmt.Sprintf("[%s]", strings.Join(flags, " "))
// formatKeySnippet truncates a key string to a short display snippet.
// If the key is longer than 15 characters, it returns the first 15 characters
// followed by "..." ; otherwise it returns the key unchanged.

func formatKeySnippet(key string) string {
	if len(key) <= 15 {
		return key
	}
	return fmt.Sprintf("%s...", key[:15])
}

func maskDnskeyLine(line string) string {
	parts := strings.Fields(line)
	if len(parts) < 8 {
		return line
	}
	parts[7] = formatKeySnippet(parts[7])
	return strings.Join(parts, " ")
}

func maskDsLine(line string) string {
	parts := strings.Fields(line)
	if len(parts) < 8 {
		return line
	}
	parts[7] = formatKeySnippet(parts[7])
	return strings.Join(parts, " ")
}

// maskRrsigLine replaces the signature field in a space-separated RRSIG RR string with "[sig]".
// If the line contains 13 or more fields, the 13th field (index 12) is replaced; otherwise the original line is returned.
func maskRrsigLine(line string) string {
	parts := strings.Fields(line)
	if len(parts) <= 12 {
		return line
	}
	parts[12] = "[sig]"
	return strings.Join(parts, " ")
}

// formatDuration formats d into a compact human-readable string.
// Durations less than 1 minute are shown in whole seconds (e.g. "12s").
// Durations less than 1 hour are shown in whole minutes (e.g. "12m").
// Durations less than 24 hours are shown in hours with one decimal (e.g. "2.3h").
// Longer durations are shown in days with one decimal (e.g. "1.2d").
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%.0fm", d.Minutes())
	}
	hours := d.Hours()
	if hours < 24 {
		return fmt.Sprintf("%.1fh", hours)
	}
	days := hours / 24
	return fmt.Sprintf("%.1fd", days)
}

// init registers dump-related CLI subcommands used for inspection and diagnostics.
// It attaches dumpSuffixCmd, dumpServersCmd, dumpAuthServersCmd, dumpKeysCmd, dumpDnskeysCmd, dumpZoneCmd, and dumpZonesCmd to ImrDumpCmd, adds the keys/servers/errors subcommands under auth-servers, and attaches the zone servers subcommand under zone.
func init() {
	// rootCmd.AddCommand(ImrDumpCmd)
	ImrDumpCmd.AddCommand(dumpSuffixCmd, dumpServersCmd, dumpAuthServersCmd, dumpKeysCmd, dumpDnskeysCmd, dumpZoneCmd, dumpZonesCmd, dumpTuningCmd, dumpDiscoveryCmd)
	dumpAuthServersCmd.AddCommand(newDumpKeysCmd(), newDumpServersCmd(), dumpAuthServersErrorsCmd)
	dumpZoneCmd.AddCommand(dumpZoneServersCmd, dumpZoneBackoffsCmd)
}

func PrintCacheItem(item core.Tuple[string, cache.CachedRRset], suffix string) {

	parts := strings.Split(item.Key, "::")
	if len(parts) != 2 {
		fmt.Printf("Invalid cache key format: %s (expected format: name::rrtype)\n", item.Key)
		return
	}
	tmp, err := strconv.Atoi(parts[1])
	if err != nil {
		fmt.Printf("ATOI error for %q: %v", parts[1], err)
		return
	}

	if !dns.IsSubDomain(suffix, item.Val.Name) {
		// fmt.Printf("skipping item with name %q\n", item.Val.Name)
		return
	}

	// An expired entry is dropped and not shown, so the dump shows the
	// cache's effective state. Get drops it as a read does: for an NS RRset
	// it removes the zone's server map too, keeping a stub's, and counts the
	// servers that map listed toward the auth-server slots' next sweep.
	// Expiration is data time, so it is compared with cache.Now.
	if !item.Val.Expiration.IsZero() && item.Val.Expiration.Before(cache.Now()) {
		if Conf.Internal.RRsetCache != nil {
			Conf.Internal.RRsetCache.Get(parts[0], uint16(tmp))
		}
		return
	}

	rrtype := dns.TypeToString[uint16(tmp)]
	stateStr := validationStateString(item.Val.State)
	ttlStr := tdns.TtlPrint(item.Val.Expiration)
	transportStr := formatTransport(item.Val.Transport)
	fmt.Printf("\n%s %s (state: %s, transport: %s, TTL: %s)\n", parts[0], rrtype, stateStr, transportStr, ttlStr)

	switch item.Val.Context {
	case cache.ContextNXDOMAIN, cache.ContextNoErrNoAns:
		// NXDOMAIN: no RRset to list
		fmt.Printf("  %s %s\n", item.Val.Name, cache.CacheContextToString[item.Val.Context])
	case cache.ContextAnswer, cache.ContextGlue, cache.ContextHint, cache.ContextPriming, cache.ContextReferral:
		// Print each RR in the RRset (no RRSIGs filtering unless requested)
		ctxLabel := fmt.Sprintf("(%s)", cache.CacheContextToString[item.Val.Context])
		if item.Val.RRset == nil {
			fmt.Printf("  %s %s (no RRset)\n", item.Val.Name, ctxLabel)
			return
		}
		if len(item.Val.RRset.RRs) == 0 {
			fmt.Printf("  %s %s (no RRs)\n", item.Val.Name, ctxLabel)
			return
		}
		for _, rr := range item.Val.RRset.RRs {
			// Per-RR state is just a copy of the RRset's State (DNS RRs
			// don't carry validation state individually), which is
			// already shown on the header line above. Avoid the
			// "(state: )" empty-string render footgun for State==0
			// and skip the duplicate.
			switch rr.Header().Rrtype {
			case dns.TypeDS:
				fmt.Printf("  %s %s\n", maskDsLine(rr.String()), ctxLabel)
			case dns.TypeDNSKEY:
				fmt.Printf("  %s %s\n", maskDnskeyLine(rr.String()), ctxLabel)
			default:
				fmt.Printf("  %s %s\n", rr.String(), ctxLabel)
			}
		}
		for _, rr := range item.Val.RRset.RRSIGs {
			fmt.Printf("  %s %s\n", maskRrsigLine(rr.String()), ctxLabel)
		}
	default:
		fmt.Printf("  Context: %q", cache.CacheContextToString[item.Val.Context])
	}
}

// lessByReverseLabels compares two FQDNs by labels from right to left.
// Returns true if a < b in that ordering.
func lessByReverseLabels(a, b string) bool {
	// Canonical order is octet order with US-ASCII A-Z folded (RFC 4034 6.1);
	// strings.ToLower folds by Unicode and rewrites non-UTF-8 octets, so two
	// distinct names could sort as one.
	an := core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(a)))
	bn := core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(b)))
	// Fast path equal
	if an == bn {
		return false
	}
	al := dns.SplitDomainName(an)
	bl := dns.SplitDomainName(bn)
	// Compare from the rightmost label (closest to root)
	for ai, bi := len(al)-1, len(bl)-1; ai >= 0 && bi >= 0; ai, bi = ai-1, bi-1 {
		if al[ai] == bl[bi] {
			continue
		}
		return al[ai] < bl[bi]
	}
	// All compared equal up to the shorter; shorter one sorts first
	return len(al) < len(bl)
}

// truncateKey returns the first n characters of k (if longer) followed by "..."
// If k is shorter than n, returns k as-is.
func truncateKey(k string, n int) string {
	k = strings.TrimSpace(k)
	if n <= 0 {
		return ""
	}
	if len(k) <= n {
		return k
	}
	return k[:n] + "..."
}
