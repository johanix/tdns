/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

type ScanRequest struct {
	Cmd              string
	ParentZone       string
	ScanZones        []string
	ScanType         ScanType // "cds" | "csync" | "dnskey"
	ScanTuples       []ScanTuple
	ChildZone        string
	CurrentChildData ChildDelegationData // Current parent-side delegation data for child
	ZoneData         *ZoneData
	RRtype           uint16
	Edns0Options     *edns0.MsgOptions
	Response         chan ScanResponse
	JobID            string // Job ID for async processing
}

type ScanResponse struct {
	Time     time.Time
	Zone     string
	RRtype   uint16
	RRset    core.RRset
	Msg      string
	Error    bool
	ErrorMsg string
}

//
// This will wait forever on an external signal, but even better would be
// if we could wait on an external signal OR an internal quit channel. TBD.

type Scanner struct {
	AuthQueryQ chan AuthQueryRequest
	// conf is how the IMR is resolved, at the point of use -- see imr(). The
	// Scanner deliberately does not keep an *Imr of its own.
	conf               *Config
	Options            []string
	AtApexChecks       int
	AtApexInterval     time.Duration
	OnDelegationChange func(parentZone string, zd *ZoneData, resp ScanTupleResponse) delegationApplyResult
	LogFile            string
	LogTemplate        string
	LogConf            LogConf // the log: section, for the rotation of the files AddLogger opens (#974)
	Log                map[string]*log.Logger
	Verbose            bool
	Debug              bool
	Jobs               map[string]*ScanJobStatus
	JobsMutex          sync.RWMutex

	childLocks     sync.Map         // canonical child name -> *sync.Mutex; see scanChildAndApply
	pendingApplies sync.Map         // canonical child name -> <-chan ZoneUpdateResult; see awaitPendingApply
	pendingEvents  sync.Map         // canonical child name -> SyncLogEvent of the change still queued
	poll           scannerPollState // scanner_poll.go

	// queryChild, queryChildServers, validateRRset and validateDenial stand in,
	// in tests, for the network behind the CDS and CSYNC paths: asking every
	// child nameserver, for the one answer they agree on
	// (queryAllNSAndCompareWithDenial) or for what each of them answers
	// (queryAllNS), and the IMR's validator. Nil in production; see
	// askChildWithDenial, askChildServers, validateChildData and
	// validateChildDenial.
	queryChild        func(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset) (*core.RRset, []*core.RRset, bool, error)
	queryChildServers func(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset) ([]childAnswer, error)
	validateRRset     func(ctx context.Context, rrset *core.RRset) (cache.ValidationState, error)
	validateDenial    func(ctx context.Context, qname string, qtype uint16, proof []*core.RRset) (cache.ValidationState, error)

	// childPort is the port the child's nameservers are asked on. Empty: 53.
	// A test sets it, as the double it asks cannot listen on 53.
	childPort string
}

// imr resolves the IMR at the point of use.
//
// Not a cached field, and not captured when the Scanner is built, because
// neither works: InitImrEngine publishes the IMR asynchronously and routinely
// finishes AFTER the engines start (see DelegationSyncher's PROXY-SYNC arm for
// the same race), so anything captured at construction would be nil forever.
//
// It used to be latched inside the SCAN arm of the ScannerEngine loop instead,
// which is enqueued only on receipt of a generalized NOTIFY. That made every
// other entry point into the scanner depend on an unrelated NOTIFY having
// arrived first: on a freshly started parent the UPDATE-scheme coherence check
// refused every child update as incoherent, reporting an IMR that was in fact
// initialized and usable, until some unrelated NOTIFY happened to latch the
// pointer (#503). Two schemes specified as independent alternatives were
// hard-coupled, invisibly.
//
// Resolving here removes the class rather than moving the assignment: there is
// no window in which a copy can be stale, and a nil return now means what the
// callers' guards already assume it means -- the IMR is genuinely not usable.
//
// The readiness check is the documented protocol for this pointer: publishImr
// stores the IMR and THEN announces it, so a reader that checks Published()
// first is guaranteed a fully constructed value.
func (scanner *Scanner) imr() *Imr {
	if scanner == nil || scanner.conf == nil {
		return nil
	}
	if !scanner.conf.Internal.ImrReady.Published() {
		return nil
	}
	return scanner.conf.Internal.ImrEngine
}

func (scanner *Scanner) HasOption(name string) bool {
	for _, opt := range scanner.Options {
		if strings.EqualFold(opt, name) {
			return true
		}
	}
	return false
}

func NewScanner(authqueryq chan AuthQueryRequest, verbose, debug bool) *Scanner {
	return &Scanner{
		AuthQueryQ:  authqueryq,
		Log:         map[string]*log.Logger{},
		LogTemplate: "/var/log/tdns/scanner-%s.log",
		Verbose:     verbose,
		Debug:       debug,
		Jobs:        make(map[string]*ScanJobStatus),
	}
}

// GenerateJobID generates a unique job ID using crypto/rand.
func GenerateJobID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("GenerateJobID: crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func (scanner *Scanner) AddLogger(rrtype string) error {
	lg := log.New(scanner.LogConf.rotatingWriter(fmt.Sprintf(scanner.LogTemplate, rrtype)),
		fmt.Sprintf("%s scanner: ", rrtype), log.Lshortfile)
	scanner.Log[rrtype] = lg
	scanner.Log[rrtype] = log.Default()
	return nil
}

func ScannerEngine(ctx context.Context, conf *Config) error {
	scannerq := conf.Internal.ScannerQ
	authqueryq := conf.Internal.AuthQueryQ
	interval := viper.GetInt("scanner.interval")
	if interval < 10 {
		interval = 10
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)

	// Quiet by default. A poll round scans every child with a DS, and the scan
	// functions narrate every step to scanner.Log, with RRset dumps when Debug is
	// set. What a scan decided is logged once per scan instead
	// (scanChildAndApply). scanner.verbose brings the narration back, and
	// scanner.debug adds the RRset dumps. Read at startup: a change needs a
	// restart.
	debug := viper.GetBool("scanner.debug")
	scanner := NewScanner(authqueryq, debug || viper.GetBool("scanner.verbose"), debug)
	scanner.Options = viper.GetStringSlice("scanner.options")
	scanner.AtApexChecks = viper.GetInt("scanner.at-apex.checks")
	if scanner.AtApexChecks < 1 {
		scanner.AtApexChecks = 1
	}
	atApexIntervalSec := viper.GetInt("scanner.at-apex.interval")
	if atApexIntervalSec < 1 {
		atApexIntervalSec = 300
	}
	scanner.AtApexInterval = time.Duration(atApexIntervalSec) * time.Second
	scanner.logTrustConfig()
	scanner.LogConf = conf.Log
	scanner.AddLogger("CDS")
	scanner.AddLogger("CSYNC")
	scanner.AddLogger("DNSKEY")
	scanner.AddLogger("GENERIC")
	if !scanner.Verbose {
		for rrtype := range scanner.Log {
			scanner.Log[rrtype] = discardLog
		}
	}

	// Wire callback to apply delegation changes via CHILD-UPDATE.
	// Handles both CDS (DS adds/removes) and CSYNC (NS/glue adds/removes).
	scanner.OnDelegationChange = func(parentZone string, zd *ZoneData, resp ScanTupleResponse) delegationApplyResult {
		return scanner.applyDelegationChange(ctx, parentZone, zd, resp)
	}

	// Finish initialising BEFORE publishing. Publication is what other
	// goroutines synchronise on, and this used to publish first: an API
	// request or an UPDATE arriving in that window got a Scanner whose conf
	// was still nil, and scanner.imr() dereferences it.
	scanner.conf = conf
	scanner.poll.interval = time.Duration(interval) * time.Second
	conf.Internal.PublishScanner(scanner)

	lg.Info("ScannerEngine: starting")
	defer ticker.Stop()
	scanner.notePollConf(scanner.pollConf())

	for {
		select {
		case <-ctx.Done():
			lg.Info("ScannerEngine: context cancelled")
			return nil
		case <-ticker.C:
			pc := scanner.pollConf()
			scanner.notePollConf(pc)
			if pc.Enabled {
				if !scanner.startPollRound(ctx, pollParents(Zones.Items()), pc) {
					lg.Debug("ScannerEngine: the previous poll round is still running, skipping this tick")
				}
			}

		case sr, ok := <-scannerq:
			if !ok {
				lg.Info("ScannerEngine: scannerq closed")
				return nil
			}
			switch sr.Cmd {
			case "SCAN":
				// Bridge NOTIFY → ScanTuples: if ScanTuples is empty but
				// ChildZone+RRtype are set (from NOTIFY), synthesize a tuple.
				if len(sr.ScanTuples) == 0 && sr.ChildZone != "" && sr.RRtype != 0 {
					switch sr.RRtype {
					case dns.TypeCDS:
						sr.ScanType = ScanCDS
					case dns.TypeCSYNC:
						sr.ScanType = ScanCSYNC
					case dns.TypeDNSKEY:
						sr.ScanType = ScanDNSKEY
					}

					tuple := ScanTuple{
						Zone: sr.ChildZone,
					}

					// The current DS comes from the delegation backend, read by
					// scanChildAndApply under the child's lock. A parent zone
					// that accepts child updates MUST have a DelegationBackend
					// (enforced at config-validation time). Without it the
					// scanner has no way to know the current DS state, so every
					// CDS-NOTIFY would look like a fresh delegation and DS
					// records would accumulate without ever being removed.
					if sr.ZoneData == nil {
						lg.Error("ScannerEngine: no ZoneData on scan request, cannot compute current delegation state", "child", sr.ChildZone)
					} else if sr.ZoneData.DelegationBackend == nil {
						if sr.ZoneData.Option(OptAllowChildUpdates) {
							lg.Error("ScannerEngine: zone allows child updates but has no DelegationBackend; diff against empty current state will produce spurious adds (invariant violation)", "child", sr.ChildZone, "parent", sr.ZoneData.ZoneName)
						} else {
							lg.Warn("ScannerEngine: parent zone has no DelegationBackend, cannot read current DS for diff", "child", sr.ChildZone, "parent", sr.ZoneData.ZoneName)
						}
					}

					sr.ScanTuples = []ScanTuple{tuple}
					lg.Info("ScannerEngine: synthesized ScanTuple from NOTIFY", "child", sr.ChildZone, "scanType", ScanTypeToString[sr.ScanType])
				}

				lg.Info("ScannerEngine: received SCAN request", "tuples", len(sr.ScanTuples), "jobID", sr.JobID)

				// Create or update job status
				jobID := sr.JobID
				if jobID == "" {
					var err error
					jobID, err = GenerateJobID()
					if err != nil {
						lg.Error("ScannerEngine: failed to generate job ID", "error", err)
						continue
					}
				}

				job := &ScanJobStatus{
					JobID:           jobID,
					Status:          "processing",
					CreatedAt:       time.Now(),
					TotalTuples:     len(sr.ScanTuples),
					IgnoredTuples:   0,
					ErrorTuples:     0,
					ProcessedTuples: 0,
				}
				startedAt := time.Now()
				job.StartedAt = &startedAt

				scanner.JobsMutex.Lock()
				scanner.Jobs[jobID] = job
				scanner.JobsMutex.Unlock()

				// Create response channel for collecting all scan results
				responseCh := make(chan ScanTupleResponse, len(sr.ScanTuples))
				var wg sync.WaitGroup

				for _, tuple := range sr.ScanTuples {
					if tuple.Zone == "" {
						lg.Warn("ScannerEngine: zone unspecified, ignoring")
						job.IgnoredTuples++
						continue
					}

					lg.Debug("ScannerEngine: processing zone", "zone", tuple.Zone, "currentData", fmt.Sprintf("%+v", tuple.CurrentData))
					wg.Add(1)

					// Each scan runs in its own goroutine, under runScanJob: a
					// panic there fails that scan alone (scanner_panic.go).
					parentName := parentZoneName(sr.ZoneData)

					switch sr.ScanType {
					/*
						case ScanRRtype:
							log.Printf("ScannerEngine: ScanRRtype not implemented")
							err := conf.Internal.ImrEngine.SendRfc9567ErrorReport(ctx, tuple.Zone, sr.RRtype, edns0.EDECSyncScannerNotImplemented, sr.Edns0Options)
							//if err != nil {
							//	lg.Error("ScannerEngine: SendRfc9567ErrorReport failed", "error", err)
							//}
							go func(t ScanTuple) {
								defer wg.Done()
								newData := CurrentScanData{}
								response := ScanTupleResponse{
									Qname:    t.Zone,
									ScanType: sr.ScanType,
									Options:  t.Options,
									NewData:  newData.ToJSON(),
									Error:    true,
									ErrorMsg: "ScanRRtype not implemented",
								}
								responseCh <- response
							}(tuple)
					*/
					case ScanCDS:
						if sr.ZoneData != nil {
							lg.Debug("ScannerEngine: dispatching a CDS scan", "child", tuple.Zone)
							go func(t ScanTuple, parentZD *ZoneData) {
								runScanJob(&wg, responseCh, parentName, sr.ScanType, t, func() {
									responseCh <- scanner.scanChildAndApply(ctx, parentZD, sr.ScanType, t, sr.Edns0Options, nil)
								})
							}(tuple, sr.ZoneData)
						} else {
							lg.Debug("ScannerEngine: dispatching CheckCDS")
							go func(t ScanTuple) {
								runScanJob(&wg, responseCh, parentName, sr.ScanType, t, func() {
									scanner.CheckCDS(ctx, t, sr.ScanType, sr.Edns0Options, responseCh)
								})
							}(tuple)
						}
					case ScanCSYNC:
						if sr.ZoneData != nil {
							lg.Debug("ScannerEngine: dispatching a CSYNC scan", "child", tuple.Zone)
							go func(t ScanTuple, parentZD *ZoneData) {
								runScanJob(&wg, responseCh, parentName, sr.ScanType, t, func() {
									responseCh <- scanner.scanChildAndApply(ctx, parentZD, sr.ScanType, t, sr.Edns0Options, nil)
								})
							}(tuple, sr.ZoneData)
						} else {
							lg.Warn("ScannerEngine: CSYNC scan without parent zone data not yet supported")
							go func(t ScanTuple) {
								defer wg.Done()
								responseCh <- ScanTupleResponse{
									Qname:    t.Zone,
									ScanType: sr.ScanType,
									Error:    true,
									ErrorMsg: "CSYNC scan without parent zone data not yet supported",
								}
							}(tuple)
						}
					case ScanDNSKEY:
						lg.Debug("ScannerEngine: dispatching CheckDNSKEY")
						go func(t ScanTuple) {
							runScanJob(&wg, responseCh, parentName, sr.ScanType, t, func() {
								scanner.CheckDNSKEY(ctx, t, sr.ScanType, sr.Edns0Options, responseCh)
							})
						}(tuple)
					}
				}

				// Wait for all scans to complete and collect responses. A change
				// a scan found has already been applied, by scanChildAndApply
				// under the child's lock.
				go func(jobID string) {
					wg.Wait()
					close(responseCh)

					// Collect all responses
					var responses []ScanTupleResponse
					for resp := range responseCh {
						responses = append(responses, resp)
					}

					// Update job status
					scanner.JobsMutex.Lock()
					job, exists := scanner.Jobs[jobID]
					if exists {
						job.Responses = responses
						job.ProcessedTuples = len(responses)
						job.Status = "completed"
						completedAt := time.Now()
						job.CompletedAt = &completedAt
					}
					scanner.JobsMutex.Unlock()

					lg.Info("ScannerEngine: job completed", "jobID", jobID, "responses", len(responses))
				}(jobID)
			default:
				lg.Warn("ScannerEngine: unknown command, ignoring", "cmd", sr.Cmd)
			}
		}
	}
}

// findEnclosingZoneNS determines the enclosing zone for a given name and returns
// the zone name and its NS RRset. If the name is a zone (has SOA), it returns that zone's NS.
// Otherwise, it finds the parent zone and returns the parent's NS.
// Returns: (zoneName, nsRRset, error)
func (imr *Imr) findEnclosingZoneNS(ctx context.Context, qname string, lg *log.Logger) (string, *core.RRset, error) {
	// Step 1: Determine if the name is a zone by querying for SOA
	soaResp, err := imr.ImrQuery(ctx, qname, dns.TypeSOA, dns.ClassINET)
	if err != nil {
		return "", nil, fmt.Errorf("error querying SOA for %s: %v", qname, err)
	}

	var zoneName string
	var nsRRset *core.RRset

	if soaResp != nil && soaResp.RRset != nil && len(soaResp.RRset.RRs) > 0 {
		// The name is a zone - query for NS RRset
		if lg != nil {
			lg.Printf("findEnclosingZoneNS: %s is a zone (SOA found), querying for NS RRset", qname)
		}
		zoneName = qname
		nsResp, err := imr.ImrQuery(ctx, qname, dns.TypeNS, dns.ClassINET)
		if err != nil {
			return "", nil, fmt.Errorf("error querying NS for zone %s: %v", qname, err)
		}
		if nsResp == nil || nsResp.RRset == nil || len(nsResp.RRset.RRs) == 0 {
			return "", nil, fmt.Errorf("no NS RRset found for zone %s", qname)
		}
		nsRRset = nsResp.RRset
	} else {
		// The name is not a zone - find the parent zone
		if lg != nil {
			lg.Printf("findEnclosingZoneNS: %s is not a zone (no SOA), finding parent zone", qname)
		}
		parentZone, err := imr.ParentZone(qname)
		if err != nil {
			return "", nil, fmt.Errorf("error finding parent zone for %s: %v", qname, err)
		}
		zoneName = parentZone
		if lg != nil {
			lg.Printf("findEnclosingZoneNS: parent zone for %s is %s, querying for NS RRset", qname, parentZone)
		}
		nsResp, err := imr.ImrQuery(ctx, parentZone, dns.TypeNS, dns.ClassINET)
		if err != nil {
			return "", nil, fmt.Errorf("error querying NS for parent zone %s: %v", parentZone, err)
		}
		if nsResp == nil || nsResp.RRset == nil || len(nsResp.RRset.RRs) == 0 {
			return "", nil, fmt.Errorf("no NS RRset found for parent zone %s", parentZone)
		}
		nsRRset = nsResp.RRset
	}

	return zoneName, nsRRset, nil
}

// queryAllNSAndCompare queries all nameservers in an NS RRset for a given qname/qtype,
// compares the responses, and returns a representative RRset and whether all NS were in sync.
// Returns: (responseRRset, allInSync, error)
func (scanner *Scanner) queryAllNSAndCompare(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, imr *Imr, lg *log.Logger) (*core.RRset, bool, error) {
	rrset, _, inSync, err := scanner.queryAllNSAndCompareWithDenial(ctx, qname, qtype, nsRRset, imr, lg)
	return rrset, inSync, err
}

// queryAllNSAndCompareWithDenial is queryAllNSAndCompare, and the authority
// section the nameserver of the representative RRset sent with it
// (authQueryWithDenial): when the RRset is empty, the proof that there is no
// such RRset; when it was synthesized from a wildcard, the proof that goes
// with it. It goes with the first answer, as the RRSIGs of a non-empty RRset
// do.
func (scanner *Scanner) queryAllNSAndCompareWithDenial(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, imr *Imr, lg *log.Logger) (*core.RRset, []*core.RRset, bool, error) {
	answers, queryErrors, err := scanner.queryAllNS(ctx, qname, qtype, nsRRset, nil, imr, lg)
	if err != nil {
		return nil, nil, false, err
	}
	rrsets := make([]*core.RRset, len(answers))
	for i, a := range answers {
		rrsets[i] = a.RRset
	}
	base, inSync, err := compareChildAnswers(qname, qtype, rrsets, queryErrors, lg, scanner.Verbose, scanner.Debug)
	if err != nil {
		return nil, nil, false, err
	}
	// compareChildAnswers returns the first answer as the representative one.
	return base, answers[0].Denial, inSync, nil
}

// childAnswer is what one of a child's nameservers answered for a query: the
// RRset, with the RRSIGs it sent, empty when it answered with authority that
// there is none; and the authority section of its answer (authQueryWithDenial).
type childAnswer struct {
	NS     string
	RRset  *core.RRset
	Denial []*core.RRset
}

// queryAllNS queries all nameservers in an NS RRset for a given qname/qtype
// and returns what each one that answered said, in the order of the NS RRset,
// and why each of the others gave no answer.
//
// glue holds the A and AAAA records the caller knows for the nameservers. A
// nameserver that has some is asked at those addresses and not looked up, and
// so does not need imr. The delegation check does this for a nameserver an
// update adds together with its glue, which the resolver cannot know yet. The
// others are looked up through imr.
func (scanner *Scanner) queryAllNS(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, glue []dns.RR, imr *Imr, lg *log.Logger) ([]childAnswer, []string, error) {
	// IMR may be disabled or the generalized-NOTIFY path may have
	// reached the scanner before the IMR singleton was initialized;
	// without this guard the subsequent imr.ImrQuery(...) call
	// dereferences a nil *Imr and panics the tdns-authv2 process
	// from inside a server handler goroutine, killing the daemon on
	// otherwise-accepted NOTIFY(CDS/CSYNC) traffic.
	if imr == nil && len(glue) == 0 {
		return nil, nil, fmt.Errorf("queryAllNSAndCompare: no IMR available yet; cannot compare child NS data")
	}
	// Extract nameserver names from NS RRset
	var nsNames []string
	for _, rr := range nsRRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			nsNames = append(nsNames, ns.Ns)
		}
	}

	if len(nsNames) == 0 {
		return nil, nil, fmt.Errorf("no nameservers found in NS RRset")
	}

	if lg != nil {
		lg.Printf("queryAllNSAndCompare: querying %s %s from %d nameservers: %v", qname, dns.TypeToString[qtype], len(nsNames), nsNames)
	}

	// Query each nameserver and collect the answers. A nameserver that answers
	// with authority that there is no such RRset (AuthQueryEngine returns an
	// empty RRset) has answered, and is compared like any other: the result is
	// empty only when every nameserver that answered agrees it is. One that
	// cannot be reached, or answers with an error or without authority, is left
	// out, and named in the error when no nameserver answered.
	var answers []childAnswer
	var queryErrors []string

	port := scanner.childPort
	if port == "" {
		port = "53"
	}
	for _, nsName := range nsNames {
		// Get A/AAAA records for the nameserver: the glue the caller has for it,
		// or else what the resolver finds.
		v4, v6 := glueAddresses(glue, nsName, port)
		haveGlue := len(v4)+len(v6) > 0
		if !haveGlue && imr == nil {
			queryErrors = append(queryErrors, fmt.Sprintf("%s: no glue, and no IMR available yet to look it up", nsName))
			continue
		}
		for _, rrtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if haveGlue {
				break
			}
			addrResp, err := imr.ImrQuery(ctx, nsName, rrtype, dns.ClassINET)
			if err != nil {
				if scanner.Verbose && lg != nil {
					lg.Printf("queryAllNSAndCompare: error querying %s for NS %s: %v", dns.TypeToString[rrtype], nsName, err)
				}
				continue
			}
			if addrResp != nil && addrResp.RRset != nil {
				for _, rr := range addrResp.RRset.RRs {
					switch rr := rr.(type) {
					case *dns.A:
						v4 = append(v4, net.JoinHostPort(rr.A.String(), port))
					case *dns.AAAA:
						v6 = append(v6, net.JoinHostPort(rr.AAAA.String(), port))
					}
				}
			}
		}
		nsAddrs := nameserverAddressOrder(v4, v6)

		if len(nsAddrs) == 0 {
			if lg != nil {
				lg.Printf("queryAllNSAndCompare: no addresses found for NS %s, skipping", nsName)
			}
			queryErrors = append(queryErrors, fmt.Sprintf("%s: no addresses", nsName))
			continue
		}

		// The first address that answers is the nameserver's answer. A nameserver
		// is left out only when none of them does.
		rrset, denial, err := scanner.askNameserverAddresses(ctx, qname, qtype, nsAddrs)
		if err != nil {
			if lg != nil {
				lg.Printf("queryAllNSAndCompare: error querying %s %s from %s: %v", qname, dns.TypeToString[qtype], nsName, err)
			}
			queryErrors = append(queryErrors, fmt.Sprintf("%s: %v", nsName, err))
			continue
		}
		if rrset == nil {
			rrset = &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: qtype}
		}
		if len(rrset.RRs) == 0 && lg != nil {
			lg.Printf("queryAllNSAndCompare: %s serves no %s %s", nsName, qname, dns.TypeToString[qtype])
		}
		answers = append(answers, childAnswer{NS: nsName, RRset: rrset, Denial: denial})
	}
	return answers, queryErrors, nil
}

// maxNameserverAddresses bounds how many of one nameserver's addresses a query
// tries. The nameservers are asked one query at a time by AuthQueryEngine, and a
// dead address costs the dial timeout (two seconds), or four if the server
// takes the connection and then says nothing (the dial, then two seconds to
// write and read), so a nameserver that is down costs at most this many of
// those -- eight seconds, sixteen at the worst -- and the others wait for it.
const maxNameserverAddresses = 4

// glueAddresses returns the addresses of nsName that glue holds, as host:port,
// IPv4 and IPv6 apart.
func glueAddresses(glue []dns.RR, nsName, port string) (v4, v6 []string) {
	for _, rr := range glue {
		if !core.EqualNames(rr.Header().Name, nsName) {
			continue
		}
		switch rr := rr.(type) {
		case *dns.A:
			v4 = append(v4, net.JoinHostPort(rr.A.String(), port))
		case *dns.AAAA:
			v6 = append(v6, net.JoinHostPort(rr.AAAA.String(), port))
		}
	}
	return v4, v6
}

// nameserverAddressOrder is the order a nameserver's addresses are tried in: the
// first IPv4 address, the first IPv6 address, the second of each, and so on, up
// to maxNameserverAddresses. Both families are tried before either is tried
// twice, so an IPv4 address that does not answer does not keep an IPv6 one that
// does from being reached.
func nameserverAddressOrder(v4, v6 []string) []string {
	var order []string
	for i := 0; len(order) < maxNameserverAddresses && (i < len(v4) || i < len(v6)); i++ {
		if i < len(v4) {
			order = append(order, v4[i])
		}
		if i < len(v6) && len(order) < maxNameserverAddresses {
			order = append(order, v6[i])
		}
	}
	return order
}

// askNameserverAddresses asks one nameserver, at its addresses in turn, for
// (qname, qtype), and returns the first answer. Any failure to answer (no
// connection, no reply, an error rcode, a reply that is not authoritative)
// moves on to the next address. When none answers, the error says what each
// said. Once ctx is done no address is tried, the first included.
func (scanner *Scanner) askNameserverAddresses(ctx context.Context, qname string, qtype uint16, addrs []string) (*core.RRset, []*core.RRset, error) {
	var failures []string
	for _, addr := range addrs {
		if ctx.Err() != nil {
			failures = append(failures, ctx.Err().Error())
			break
		}
		rrset, denial, err := scanner.authQueryWithDenial(qname, addr, qtype, "tcp")
		if err == nil {
			return rrset, denial, nil
		}
		failures = append(failures, fmt.Sprintf("%s: %v", addr, err))
	}
	return nil, nil, fmt.Errorf("no answer at any address (%s)", strings.Join(failures, "; "))
}

// errNoChildAnswers says that no nameserver answered, and why each gave no
// answer.
func errNoChildAnswers(qtype uint16, queryErrors []string) error {
	return fmt.Errorf("no %s RRsets retrieved from any nameserver: %s", dns.TypeToString[qtype], strings.Join(queryErrors, "; "))
}

// compareChildAnswers is the verdict half of queryAllNSAndCompare: the first
// answer, and whether every answer carries the same RRset. An empty answer
// counts, so one nameserver serving an RRset that another says does not exist
// is a disagreement. No answer at all is an error that says why each
// nameserver gave none.
func compareChildAnswers(qname string, qtype uint16, answers []*core.RRset, queryErrors []string, lg *log.Logger, verbose, debug bool) (*core.RRset, bool, error) {
	if lg == nil {
		lg = discardLog
	}
	typeStr := dns.TypeToString[qtype]

	if len(answers) == 0 {
		return nil, false, errNoChildAnswers(qtype, queryErrors)
	}

	// If only one response, we can't compare but return it
	if len(answers) == 1 {
		lg.Printf("queryAllNSAndCompare: only one %s RRset retrieved (cannot compare)", typeStr)
		return answers[0], true, nil // Consider it "in sync" since there's only one
	}

	base := answers[0]
	allInSync := true
	for _, other := range answers[1:] {
		if changed, adds, removes := core.RRsetDiffer(qname, base.RRs, other.RRs, qtype, lg, verbose, debug); changed {
			lg.Printf("queryAllNSAndCompare: %s RRsets differ between nameservers. Adds: %d, Removes: %d", typeStr, len(adds), len(removes))
			allInSync = false
		}
	}

	if allInSync {
		lg.Printf("queryAllNSAndCompare: all %d nameservers have identical %s RRsets", len(answers), typeStr)
	}

	return base, allInSync, nil
}

// childRRsetFetcher adapts queryAllNSAndCompare -- ask every nameserver in
// nsRRset and require agreement -- to the childRRsetFetcher the RFC 7477 rules
// take (delegation_csync.go). The CSYNC scan and the UPDATE-path coherence
// check both use it, so an asserted change is verified exactly the way a
// scanned one is.
func (scanner *Scanner) childRRsetFetcher(nsRRset *core.RRset, lg *log.Logger) childRRsetFetcher {
	return func(ctx context.Context, name string, qtype uint16) ([]dns.RR, bool, error) {
		rrset, inSync, err := scanner.askChild(ctx, name, qtype, nsRRset, lg)
		if err != nil {
			return nil, false, err
		}
		if rrset == nil {
			return nil, inSync, nil
		}
		return rrset.RRs, inSync, nil
	}
}

func (scanner *Scanner) CheckCDS(ctx context.Context, tuple ScanTuple, scanType ScanType, options *edns0.MsgOptions, responseCh chan<- ScanTupleResponse) {
	scanLog := scanner.Log["CDS"]
	if scanLog == nil {
		scanLog = log.Default()
	}

	zone := tuple.Zone
	lg.Debug("ScannerEngine: checking CDS", "zone", zone)

	// Prepare response
	newData := CurrentScanData{}
	response := ScanTupleResponse{
		Qname:    zone,
		ScanType: scanType,
		Options:  tuple.Options,
		NewData:  newData.ToJSON(),
	}

	// Both branches below dereference the IMR directly. Resolved and checked
	// once here rather than at each: a nil deref in this function panics a
	// server handler goroutine and takes the daemon down, which is the same
	// hazard queryAllNSAndCompare's guard exists for.
	imr := scanner.imr()
	if imr == nil {
		scanLog.Printf("CheckCDS: Zone %s: no IMR available yet", zone)
		response.Error = true
		response.ErrorMsg = "no IMR available yet; cannot check CDS"
		responseCh <- response
		return
	}

	// Check if "all-ns" option is set
	checkAllNS := false
	for _, opt := range tuple.Options {
		if strings.EqualFold(opt, "all-ns") {
			checkAllNS = true
			break
		}
	}

	if !checkAllNS {
		// Simple case: just query for CDS and compare to CurrentData
		resp, err := imr.ImrQuery(ctx, zone, dns.TypeCDS, dns.ClassINET)
		if err != nil {
			scanLog.Printf("CheckCDS: Zone %s: error from ImrQuery: %v", zone, err)
			response.Error = true
			response.ErrorMsg = fmt.Sprintf("error from ImrQuery: %v", err)
			responseCh <- response
			return
		}
		if resp == nil || resp.RRset == nil {
			scanLog.Printf("CheckCDS: Zone %s: no CDS RRset found", zone)
			response.Error = false
			response.DataChanged = false
			responseCh <- response
			return
		}

		newData.CDS = resp.RRset
		response.NewData = newData.ToJSON()
		response.AllNSInSync = false // Not applicable when "all-ns" is not set

		// Compare with CurrentData.CDS if present
		if tuple.CurrentData.CDS != nil {
			changed, adds, removes := core.RRsetDiffer(zone, resp.RRset.RRs, tuple.CurrentData.CDS.RRs, dns.TypeCDS, scanLog, scanner.Verbose, scanner.Debug)
			response.DataChanged = changed
			if changed {
				scanLog.Printf("CheckCDS: Zone %s: CDS RRset changed. Adds: %d, Removes: %d", zone, len(adds), len(removes))
			} else {
				scanLog.Printf("CheckCDS: Zone %s: CDS RRset unchanged", zone)
			}
		} else {
			response.DataChanged = true // New data found where none existed before
			scanLog.Printf("CheckCDS: Zone %s: CDS RRset found (no previous data to compare)", zone)
		}
		responseCh <- response
		return
	}

	// "all-ns" option is set: check all authoritative nameservers
	scanLog.Printf("CheckCDS: Zone %s: checking all authoritative nameservers", zone)

	// Find the enclosing zone and its NS RRset
	_, nsRRset, err := imr.findEnclosingZoneNS(ctx, zone, scanLog)
	if err != nil {
		scanLog.Printf("CheckCDS: Zone %s: error finding enclosing zone NS: %v", zone, err)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("error finding enclosing zone NS: %v", err)
		responseCh <- response
		return
	}

	// Query CDS from all nameservers and compare
	cdsRRset, allInSync, err := scanner.queryAllNSAndCompare(ctx, zone, dns.TypeCDS, nsRRset, imr, scanLog)
	if err != nil {
		scanLog.Printf("CheckCDS: Zone %s: error querying all NS: %v", zone, err)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("error querying all NS: %v", err)
		responseCh <- response
		return
	}

	newData.CDS = cdsRRset
	response.NewData = newData.ToJSON()
	response.AllNSInSync = allInSync

	if !allInSync {
		scanLog.Printf("CheckCDS: Zone %s: nameservers are not in sync for CDS", zone)
	}

	// Compare with CurrentData.CDS if present
	if tuple.CurrentData.CDS != nil {
		changed, adds, removes := core.RRsetDiffer(zone, cdsRRset.RRs, tuple.CurrentData.CDS.RRs, dns.TypeCDS, scanLog, scanner.Verbose, scanner.Debug)
		response.DataChanged = changed
		if changed {
			scanLog.Printf("CheckCDS: Zone %s: CDS RRset changed compared to CurrentData. Adds: %d, Removes: %d", zone, len(adds), len(removes))
		} else {
			scanLog.Printf("CheckCDS: Zone %s: CDS RRset unchanged compared to CurrentData", zone)
		}
	} else if len(cdsRRset.RRs) == 0 {
		// Every nameserver says there is no CDS, and none was known.
		response.DataChanged = false
		scanLog.Printf("CheckCDS: Zone %s: no CDS RRset served (no previous data to compare)", zone)
	} else {
		response.DataChanged = true // New data found where none existed before
		scanLog.Printf("CheckCDS: Zone %s: CDS RRset retrieved (no previous data to compare)", zone)
	}

	responseCh <- response
}

// ProcessCSYNCNotify handles a CSYNC NOTIFY by querying CSYNC, NS, and glue
// from child nameservers, diffing against current delegation data, and
// reporting NS/glue adds/removes in the ScanTupleResponse.
// The scanner is read-only: results are returned for the caller to act on.
// Follows RFC 7477 processing algorithm.
func (scanner *Scanner) ProcessCSYNCNotify(ctx context.Context, tuple ScanTuple, parentZD *ZoneData, scanType ScanType, options *edns0.MsgOptions, responseCh chan<- ScanTupleResponse) {
	scanLog := scanner.Log["CSYNC"]
	if scanLog == nil {
		scanLog = log.Default()
	}

	childZone := tuple.Zone
	response := ScanTupleResponse{
		Qname:    childZone,
		ScanType: scanType,
		Options:  tuple.Options,
	}

	// 1. Get child NS from parent zone data
	owner, err := parentZD.GetOwner(childZone)
	if err != nil || owner == nil {
		scanLog.Printf("ProcessCSYNCNotify: %s: cannot get owner from parent zone: %v", childZone, err)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("cannot get owner data for %s: %v", childZone, err)
		responseCh <- response
		return
	}

	nsRRsetVal := owner.RRtypes.GetOnlyRRSet(dns.TypeNS)
	nsRRset := &nsRRsetVal
	if len(nsRRset.RRs) == 0 {
		scanLog.Printf("ProcessCSYNCNotify: %s: no NS records in parent zone", childZone)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("no NS delegation for %s in parent zone", childZone)
		responseCh <- response
		return
	}

	// The parent zone's delegation policy decides what the child's data has to
	// show before any of it is copied (#637, scanner_trust.go). Under
	// require-dnssec the NS and glue below come through
	// securedChildRRsetFetcher, and each nameserver's SOA and CSYNC is
	// validated as that nameserver served it (requireSecureAnswers).
	pol := parentZD.boundDelegationPolicy()
	scanner.noteIgnoredOptions(pol, parentZD.ZoneName, childZone)
	fetch := scanner.childRRsetFetcher(nsRRset, scanLog)
	if pol.RequireDnssec {
		fetch = scanner.securedChildRRsetFetcher(pol, childZone, nsRRset, scanLog)
	}
	// fail reports err as a refusal when the policy refused the data, and as
	// an error otherwise.
	fail := func(what string, err error) {
		if isScanRefusal(err) {
			scanLog.Printf("ProcessCSYNCNotify: %s: refused: %v", childZone, err)
			refuseScan(&response, err)
		} else {
			scanLog.Printf("ProcessCSYNCNotify: %s: %s: %v", childZone, what, err)
			response.Error = true
			response.ErrorMsg = fmt.Sprintf("%s: %v", what, err)
		}
		responseCh <- response
	}
	// inconsistent reports that the child's nameservers do not show one CSYNC
	// state, and nothing is processed (RFC 9975 §3.2).
	inconsistent := func(reason string) {
		scanLog.Printf("ProcessCSYNCNotify: %s: %s, aborting", childZone, reason)
		response.Error = true
		response.ErrorMsg = reason
		responseCh <- response
	}

	// 2. Query SOA from every nameserver of the child (start serials) — RFC
	// 7477 step 1. The serials are not compared with each other: the
	// nameservers of a zone that several providers sign each count their own.
	// A nameserver's serial is held against its own CSYNC (step 6) and against
	// its own serial after the analysis (step 8), as RFC 9975 §3.2 has it.
	startSerials, err := scanner.childSOASerials(ctx, childZone, nsRRset, pol, scanLog)
	if err != nil {
		fail("error querying SOA", err)
		return
	}

	// 3. Query CSYNC from every nameserver — RFC 7477 step 2. Asked outside the
	// trust gate: a child that publishes no CSYNC asks for nothing, and a no-op
	// needs no authentication (like the CDS removal sentinel for a child without
	// a DS). Through the secured fetcher, a missing CSYNC under require-dnssec
	// was an error, which a poll would log for every such child on every round.
	// A CSYNC that is there is validated before anything is read from it.
	csyncAnswers, err := scanner.askChildServers(ctx, childZone, dns.TypeCSYNC, nsRRset, nil, scanLog)
	if err != nil {
		fail("error querying CSYNC", err)
		return
	}
	var with, without []string
	for _, a := range csyncAnswers {
		if len(a.RRset.RRs) == 0 {
			without = append(without, a.NS)
		} else {
			with = append(with, a.NS)
		}
	}
	if len(with) == 0 {
		scanLog.Printf("ProcessCSYNCNotify: %s: no CSYNC records found", childZone)
		response.DataChanged = false
		responseCh <- response
		return
	}
	if len(without) > 0 {
		inconsistent(fmt.Sprintf("CSYNC is served by %s and not by %s", strings.Join(with, ", "), strings.Join(without, ", ")))
		return
	}
	if pol.RequireDnssec {
		if err := scanner.requireSecureAnswers(ctx, csyncAnswers, pol); err != nil {
			fail("", err)
			return
		}
	}

	// Extract the CSYNC RR each nameserver serves
	var csyncs []nsCsync
	for _, a := range csyncAnswers {
		var c *dns.CSYNC
		for _, rr := range a.RRset.RRs {
			if csync, ok := rr.(*dns.CSYNC); ok {
				c = csync
				break
			}
		}
		if c == nil {
			scanLog.Printf("ProcessCSYNCNotify: %s: no CSYNC RR in response from %s", childZone, a.NS)
			response.Error = true
			response.ErrorMsg = "no CSYNC RR in response"
			responseCh <- response
			return
		}
		csyncs = append(csyncs, nsCsync{NS: a.NS, CSYNC: c})
	}

	// 3b. What the CSYNC asks for must be the same at every nameserver — RFC
	// 9975 §3.2: the immediate flag and the type bitmap. The serial field and
	// the soaminimum flag may differ, and are judged per nameserver in step 6.
	for _, c := range csyncs[1:] {
		if !csyncSameRequest(csyncs[0].CSYNC, c.CSYNC) {
			inconsistent(fmt.Sprintf("CSYNC immediate flag or type bitmap differs between nameservers (%s: %s; %s: %s)",
				csyncs[0].NS, csyncRequestString(csyncs[0].CSYNC), c.NS, csyncRequestString(c.CSYNC)))
			return
		}
	}
	// The flag and the bitmap read below are the same in every one of them.
	csyncrr := csyncs[0].CSYNC

	// 4. Validate flags — RFC 7477: reject if unknown flags set
	for _, c := range csyncs {
		if _, _, err := csyncFlags(c.CSYNC); err != nil {
			scanLog.Printf("ProcessCSYNCNotify: %s: unknown CSYNC flags set (0x%04x) at %s, aborting", childZone, c.CSYNC.Flags, c.NS)
			response.Error = true
			response.ErrorMsg = err.Error()
			responseCh <- response
			return
		}
	}
	immediate := csyncrr.Flags&csyncFlagImmediate != 0

	// 4b. Type bitmap — RFC 7477 §2.1.1.2.1: a type this parent does not
	// process means the record is not acted on.
	csynctypes, err := csyncTypes(csyncrr)
	if err != nil {
		scanLog.Printf("ProcessCSYNCNotify: %s: %v", childZone, err)
		response.Error = true
		response.ErrorMsg = err.Error()
		responseCh <- response
		return
	}

	if !immediate {
		scanLog.Printf("ProcessCSYNCNotify: %s: CSYNC does not have immediate flag set, only immediate updates are supported", childZone)
		response.Error = true
		response.ErrorMsg = errCsyncNotImmediate.Error()
		responseCh <- response
		return
	}

	// 5. Serial dedup, and 6. soaminimum check — per nameserver, each CSYNC
	// against the state of the nameserver that serves it (RFC 9975 §3.2): the
	// serial of the last CSYNC processed from it, and with soaminimum set its
	// own SOA serial. The nameservers must all come to the same answer.
	var verdicts []string
	held := 0
	for _, c := range csyncs {
		_, usesoamin, _ := csyncFlags(c.CSYNC)
		soaSerial, haveSOA := serialAt(startSerials, c.NS)
		switch {
		case scanner.ZoneCSYNCKnown(childZone, c.NS, c.CSYNC):
			verdicts = append(verdicts, fmt.Sprintf("%s: no, CSYNC serial %d already processed", c.NS, c.CSYNC.Serial))
			held++
		case usesoamin && !haveSOA:
			inconsistent(fmt.Sprintf("nameserver %s: its CSYNC sets soaminimum, and it gave no SOA to hold the serial against", c.NS))
			return
		case csyncSuppressedBySoaMinimum(usesoamin, c.CSYNC, soaSerial):
			verdicts = append(verdicts, fmt.Sprintf("%s: no, CSYNC serial %d > SOA serial %d", c.NS, c.CSYNC.Serial, soaSerial))
			held++
		default:
			verdicts = append(verdicts, c.NS+": yes")
		}
	}
	if held == len(csyncs) {
		scanLog.Printf("ProcessCSYNCNotify: %s: skipping (%s)", childZone, strings.Join(verdicts, "; "))
		response.DataChanged = false
		responseCh <- response
		return
	}
	if held > 0 {
		inconsistent(fmt.Sprintf("nameservers disagree on whether the CSYNC may be processed (%s)", strings.Join(verdicts, "; ")))
		return
	}

	// Get current delegation data from backend. A parent zone that
	// accepts child updates MUST have a DelegationBackend (enforced at
	// config-validation time). Without one, NS/glue diffs would be
	// computed against an empty current state and spurious adds would
	// accumulate (the same class of bug as DS accumulation on CDS).
	var delegationData map[string]map[uint16][]dns.RR
	if parentZD.DelegationBackend == nil {
		if parentZD.Option(OptAllowChildUpdates) {
			scanLog.Printf("ProcessCSYNCNotify: %s: parent zone %s allows child updates but has no DelegationBackend; refusing to compute diff against empty current state (invariant violation)", childZone, parentZD.ZoneName)
			response.Error = true
			response.ErrorMsg = "parent zone has no DelegationBackend"
			responseCh <- response
			return
		}
		scanLog.Printf("ProcessCSYNCNotify: %s: parent zone %s has no DelegationBackend, proceeding with empty current state", childZone, parentZD.ZoneName)
	} else {
		delegationData, err = parentZD.DelegationBackend.GetDelegationData(parentZD.ZoneName, childZone)
		if err != nil {
			scanLog.Printf("ProcessCSYNCNotify: %s: error fetching delegation data: %v", childZone, err)
			response.Error = true
			response.ErrorMsg = fmt.Sprintf("error fetching delegation data: %v", err)
			responseCh <- response
			return
		}
	}

	// 7. Process each type in the bitmap (NS first when listed) — RFC 7477
	// step 3. The rules live in delegation_csync.go (computeCsyncDelta), fed by
	// queryAllNSAndCompare for what the child serves and by the delegation
	// backend for what the parent holds.
	scanLog.Printf("ProcessCSYNCNotify: %s: CSYNC bitmap types: %v, immediate=%v", childZone, csynctypes, immediate)

	// Extract current NS from delegation data
	var currentNSRRs []dns.RR
	if delegationData != nil {
		if childData, ok := delegationData[childZone]; ok {
			if nsRRs, ok := childData[dns.TypeNS]; ok {
				currentNSRRs = nsRRs
			}
		}
	}
	currentGlue := func(owner string, t uint16) ([]dns.RR, bool) {
		if delegationData == nil {
			return nil, false
		}
		ownerData, ok := delegationData[owner]
		if !ok {
			return nil, false
		}
		glue, ok := ownerData[t]
		return glue, ok
	}
	delta, err := computeCsyncDelta(ctx, childZone, csynctypes, currentNSRRs, currentGlue,
		fetch, scanLog, scanner.Verbose, scanner.Debug)
	if isScanRefusal(err) {
		fail("", err)
		return
	}
	if err != nil {
		response.Error = true
		response.ErrorMsg = err.Error()
		responseCh <- response
		return
	}
	nsAdds, nsRemoves := delta.NSAdds, delta.NSRemoves
	glueAdds, glueRemoves := delta.GlueAdds, delta.GlueRemoves
	dataChanged := delta.Changed

	// 8. Query SOA again from every nameserver (end serials) — RFC 7477 step
	// 4. Fetched like the start SOA: RFC 7477 §3 refuses a CSYNC unless all the
	// data from these queries validates, and an end serial nobody authenticated
	// could hide a change made during the analysis. Each nameserver's end
	// serial is compared with its own start serial. One that answered only one
	// of the two queries is left out, as a nameserver that answers neither is;
	// at least one must have answered both.
	endSerials, err := scanner.childSOASerials(ctx, childZone, nsRRset, pol, scanLog)
	if err != nil {
		fail("error querying end SOA", err)
		return
	}
	stable := 0
	for _, start := range startSerials {
		endSerial, ok := serialAt(endSerials, start.NS)
		if !ok {
			scanLog.Printf("ProcessCSYNCNotify: %s: no end SOA from %s, its serial is not compared", childZone, start.NS)
			continue
		}
		if start.Serial != endSerial {
			inconsistent(fmt.Sprintf("nameserver %s: SOA serial changed during the scan (%d to %d)", start.NS, start.Serial, endSerial))
			return
		}
		stable++
	}
	if stable == 0 {
		inconsistent("no nameserver answered both the SOA query before the scan and the one after it")
		return
	}
	scanLog.Printf("ProcessCSYNCNotify: %s: SOA serial stable at %d nameserver(s)", childZone, stable)

	// 9. Update serial tracking, per nameserver. A nameserver of the
	// delegation that did not answer this scan keeps what was remembered for
	// it; one the delegation no longer names is forgotten.
	processed := make(map[string]uint32, len(csyncs))
	for _, c := range csyncs {
		processed[c.NS] = c.CSYNC.Serial
	}
	delegated := make([]string, 0, len(nsRRset.RRs))
	for _, rr := range nsRRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			delegated = append(delegated, ns.Ns)
		}
	}
	recordCsyncProcessed(childZone, processed, delegated)

	// 10. Report results
	response.DataChanged = dataChanged
	response.NSAdds = nsAdds
	response.NSRemoves = nsRemoves
	response.GlueAdds = glueAdds
	response.GlueRemoves = glueRemoves
	response.GlueSkipped = delta.GlueSkipped
	response.AllNSInSync = true
	if pol.RequireDnssec {
		response.Validation = ScanValidated
		reason := "the SOA, the CSYNC and the NS and glue copied from the child validated Secure"
		if len(delta.GlueGone) > 0 {
			// Only when a removal rested on a proof: glue kept for want of
			// one is in GlueSkipped, not here (#780 review, F2).
			reason += fmt.Sprintf(", and so did the child's proof that it no longer serves %s", strings.Join(delta.GlueGone, ", "))
		}
		response.ValidationReason = fmt.Sprintf("%s (delegation policy %q)", reason, pol.Name)
	} else {
		response.Validation = ScanUnvalidated
		response.ValidationReason = fmt.Sprintf("delegation policy %q does not require DNSSEC", pol.Name)
	}
	scanLog.Printf("ProcessCSYNCNotify: %s: accepted, %s: %s", childZone, response.Validation, response.ValidationReason)

	if dataChanged {
		scanLog.Printf("ProcessCSYNCNotify: %s: delegation changes: NS adds=%d removes=%d, glue adds=%d removes=%d",
			childZone, len(nsAdds), len(nsRemoves), len(glueAdds), len(glueRemoves))
	} else {
		scanLog.Printf("ProcessCSYNCNotify: %s: no delegation changes", childZone)
	}

	responseCh <- response
}

func (scanner *Scanner) CheckDNSKEY(ctx context.Context, tuple ScanTuple, scanType ScanType, options *edns0.MsgOptions, responseCh chan<- ScanTupleResponse) {
	lg.Info("ScannerEngine: checking DNSKEY", "zone", tuple.Zone)
	if imr := scanner.imr(); imr == nil {
		lg.Warn("ScannerEngine: no IMR available yet; not sending the error report", "zone", tuple.Zone)
	} else if err := imr.SendRfc9567ErrorReport(ctx, tuple.Zone, dns.TypeDNSKEY, edns0.EDECSyncScannerNotImplemented, options); err != nil {
		lg.Error("ScannerEngine: SendRfc9567ErrorReport failed", "error", err)
	}

	// Send response indicating not implemented
	newData := CurrentScanData{}
	response := ScanTupleResponse{
		Qname:    tuple.Zone,
		ScanType: scanType,
		Options:  tuple.Options,
		NewData:  newData.ToJSON(),
		Error:    true,
		ErrorMsg: "DNSKEY scanner not implemented",
	}
	responseCh <- response
}

// ProcessCDSNotify handles a CDS NOTIFY by querying CDS from child
// nameservers, converting CDS→DS, and diffing against current DS.
// The scanner is read-only: results (DSAdds/DSRemoves) are returned
// in the ScanTupleResponse for the caller to act on.
func (scanner *Scanner) ProcessCDSNotify(ctx context.Context, tuple ScanTuple, parentZD *ZoneData, scanType ScanType, options *edns0.MsgOptions, responseCh chan<- ScanTupleResponse) {
	scanLog := scanner.Log["CDS"]
	if scanLog == nil {
		scanLog = log.Default()
	}

	childZone := tuple.Zone
	response := ScanTupleResponse{
		Qname:    childZone,
		ScanType: scanType,
		Options:  tuple.Options,
	}

	// 1. Get child NS from parent zone data
	owner, err := parentZD.GetOwner(childZone)
	if err != nil || owner == nil {
		scanLog.Printf("ProcessCDSNotify: %s: cannot get owner from parent zone: %v", childZone, err)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("cannot get owner data for %s: %v", childZone, err)
		responseCh <- response
		return
	}

	nsRRsetVal := owner.RRtypes.GetOnlyRRSet(dns.TypeNS)
	nsRRset := &nsRRsetVal
	if len(nsRRset.RRs) == 0 {
		scanLog.Printf("ProcessCDSNotify: %s: no NS records in parent zone", childZone)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("no NS delegation for %s in parent zone", childZone)
		responseCh <- response
		return
	}

	// 2. Query CDS from all child NS via AuthQueryNG/TCP
	cdsRRset, allInSync, err := scanner.askChild(ctx, childZone, dns.TypeCDS, nsRRset, scanLog)
	if err != nil {
		scanLog.Printf("ProcessCDSNotify: %s: error querying CDS from child NS: %v", childZone, err)
		response.Error = true
		response.ErrorMsg = fmt.Sprintf("error querying CDS: %v", err)
		responseCh <- response
		return
	}
	response.AllNSInSync = allInSync

	if !allInSync {
		scanLog.Printf("ProcessCDSNotify: %s: child nameservers not in sync for CDS, aborting", childZone)
		response.Error = true
		response.ErrorMsg = "child nameservers not in sync for CDS"
		responseCh <- response
		return
	}

	if cdsRRset == nil || len(cdsRRset.RRs) == 0 {
		scanLog.Printf("ProcessCDSNotify: %s: no CDS records found at child", childZone)
		response.DataChanged = false
		responseCh <- response
		return
	}

	hasDS := tuple.CurrentData.DS != nil && len(tuple.CurrentData.DS.RRs) > 0

	// 2b. The shape of the set, before anything else (#755). A set holding an
	// algorithm-0 record in any shape but the exact RFC 8078 delete breaks the
	// rules, and RFC 7344 §4.1 says to ignore it: no change, with or without a
	// DS, so a mixed set neither deletes nor bootstraps. The delete for a
	// child with no DS asks for no change, and a no-op needs no
	// authentication. Both are settled before the trust gate, so a strict
	// parent neither validates nor bootstraps on a set it will not act on.
	switch kind, why := classifyCDS(cdsRRset.RRs); {
	case kind == cdsMalformed:
		scanLog.Printf("ProcessCDSNotify: %s: refused: malformed CDS RRset: %s", childZone, why)
		refuseScan(&response, refusef("the CDS RRset breaks RFC 8078 §4: %s; ignored, as RFC 7344 §4.1 requires", why))
		responseCh <- response
		return
	case kind == cdsDelete && !hasDS:
		scanLog.Printf("ProcessCDSNotify: %s: CDS removal sentinel but no existing DS", childZone)
		response.DataChanged = false
		responseCh <- response
		return
	}

	// 2b'. The CDNSKEY (#753). RFC 9975 §3.1: a key the CDS names and the
	// CDNSKEY does not, or the other way round, is an inconsistency, and
	// nothing changes. Settled before the trust gate for the same reason as
	// the shape: a strict parent neither validates nor bootstraps on a set
	// it will not act on.
	if err := scanner.checkCdnskey(ctx, childZone, nsRRset, cdsRRset, scanLog); err != nil {
		scanLog.Printf("ProcessCDSNotify: %s: refused: %v", childZone, err)
		refuseScan(&response, err)
		responseCh <- response
		return
	}

	// 2c. Trust gate: the parent zone's delegation policy decides whether this
	// CDS may change the DS RRset (#637, scanner_trust.go).
	pol := parentZD.boundDelegationPolicy()
	scanner.noteIgnoredOptions(pol, parentZD.ZoneName, childZone)
	cdsRRset, validation, reason, err := scanner.authenticateCDS(ctx, childZone, nsRRset, cdsRRset, hasDS, pol, scanLog)
	if err != nil {
		scanLog.Printf("ProcessCDSNotify: %s: refused: %v", childZone, err)
		refuseScan(&response, err)
		responseCh <- response
		return
	}
	response.Validation, response.ValidationReason = validation, reason
	scanLog.Printf("ProcessCDSNotify: %s: CDS accepted, %s: %s", childZone, validation, reason)

	// 3. The RFC 8078 delete. The RFC 9615 path acts on the signaling-name
	// copy, so the set is classified again; the copy must match the direct
	// answer, so a malformed copy here is a backstop, not a path.
	kind, why := classifyCDS(cdsRRset.RRs)
	if kind == cdsMalformed {
		scanLog.Printf("ProcessCDSNotify: %s: refused: malformed CDS RRset: %s", childZone, why)
		refuseScan(&response, refusef("the CDS RRset breaks RFC 8078 §4: %s; ignored, as RFC 7344 §4.1 requires", why))
		responseCh <- response
		return
	}
	if kind == cdsDelete {
		if !hasDS {
			scanLog.Printf("ProcessCDSNotify: %s: CDS removal sentinel but no existing DS", childZone)
			response.DataChanged = false
			responseCh <- response
			return
		}
		scanLog.Printf("ProcessCDSNotify: %s: CDS removal sentinel, removing %d DS records", childZone, len(tuple.CurrentData.DS.RRs))
		response.DataChanged = true
		response.DSRemoves = tuple.CurrentData.DS.RRs
		newData := CurrentScanData{CDS: cdsRRset}
		response.NewData = newData.ToJSON()
		responseCh <- response
		return
	}

	// 4. Convert CDS → DS
	var newDSRRs []dns.RR
	for _, rr := range cdsRRset.RRs {
		if cds, ok := rr.(*dns.CDS); ok {
			ds := &dns.DS{
				Hdr: dns.RR_Header{
					Name:   cds.Hdr.Name,
					Rrtype: dns.TypeDS,
					Class:  dns.ClassINET,
					Ttl:    cds.Hdr.Ttl,
				},
				KeyTag:     cds.KeyTag,
				Algorithm:  cds.Algorithm,
				DigestType: cds.DigestType,
				Digest:     cds.Digest,
			}
			newDSRRs = append(newDSRRs, ds)
		}
	}

	// 5. Compare new DS vs current DS from delegation backend
	var currentDSRRs []dns.RR
	if tuple.CurrentData.DS != nil {
		currentDSRRs = tuple.CurrentData.DS.RRs
	}

	changed, adds, removes := core.RRsetDiffer(childZone, newDSRRs, currentDSRRs, dns.TypeDS, scanLog, scanner.Verbose, scanner.Debug)
	if changed {
		// 6. The DS RRset the CDS asks for must lead to a key the child
		// publishes. A CDS can validate and still name no key.
		if err := scanner.checkDSMatchesChildKeys(ctx, childZone, nsRRset, currentDSRRs, adds, removes, scanLog); err != nil {
			scanLog.Printf("ProcessCDSNotify: %s: refused: %v", childZone, err)
			refuseScan(&response, err)
			responseCh <- response
			return
		}
	}
	response.DataChanged = changed
	if changed {
		response.DSAdds = adds
		response.DSRemoves = removes
		scanLog.Printf("ProcessCDSNotify: %s: DS changed: %d adds, %d removes", childZone, len(adds), len(removes))
	} else {
		scanLog.Printf("ProcessCDSNotify: %s: DS unchanged", childZone)
	}

	newData := CurrentScanData{
		CDS: cdsRRset,
		DS:  &core.RRset{Name: childZone, RRtype: dns.TypeDS, RRs: newDSRRs},
	}
	response.NewData = newData.ToJSON()
	responseCh <- response
}

// signalingLookup says what an RFC 9615 §4.2 signaling lookup is about: the
// record type, the signaling prefix (_dsboot for CDS, _sig0key for the KEY of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"When Child Nameservers Are
// In DNSSEC-signed Zones"), how a copy found at a signaling name is re-owned
// onto the child, and how a signaling name is asked (through the IMR, with
// DNSSEC validation).
type signalingLookup struct {
	qtype  uint16
	prefix string
	reown  func(rrset *core.RRset, childZone string) *core.RRset
	query  func(ctx context.Context, name string, qtype uint16) (*ImrResponse, error)
}

// signalingAnswer is what one signaling name answered: the IMR's response,
// the RRset in it re-owned onto the child (nil when there is none), or the
// error that kept the lookup from completing.
type signalingAnswer struct {
	ns, name string
	resp     *ImrResponse
	copy     *core.RRset
	err      error
}

// askSignalingNames asks the signaling name <prefix>.<child>._signal.<ns> of
// every nameserver in nsRRset outside childZone, in the order of nsRRset, and
// returns one answer per name. A nameserver inside the child has no signaling
// name (RFC 9615 §4.1: the child's own data cannot vouch for itself).
//
// The verdict is the caller's: the CDS scan stops at the first name that does
// not hold a validated CDS (queryCDSAtSignalingNames), child key verification
// tells the outcomes apart (selectMethod).
func askSignalingNames(ctx context.Context, sl signalingLookup, childZone string, nsRRset *core.RRset, lg *log.Logger) []signalingAnswer {
	if lg == nil {
		lg = discardLog
	}
	typeStr := dns.TypeToString[sl.qtype]
	var out []signalingAnswer
	for _, rr := range nsRRset.RRs {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		nsName := ns.Ns
		if dns.IsSubDomain(childZone, nsName) {
			lg.Printf("askSignalingNames: %s: skipping in-bailiwick NS %s", childZone, nsName)
			continue
		}
		name := signalOwnerName(sl.prefix, childZone, nsName)
		lg.Printf("askSignalingNames: %s: querying %s at signaling name %s", childZone, typeStr, name)
		a := signalingAnswer{ns: nsName, name: name}
		a.resp, a.err = sl.query(ctx, name, sl.qtype)
		if a.err == nil && a.resp != nil && a.resp.RRset != nil && len(a.resp.RRset.RRs) > 0 {
			// Re-owned onto the child before it is compared to anything, or
			// returned: everything downstream wants the child's owner, not the
			// signaling one (#688, signalCopyAtChildOwner).
			a.copy = sl.reown(a.resp.RRset, childZone)
		}
		out = append(out, a)
	}
	return out
}

// errSignalingNoImr: there is a signaling name to ask and no IMR to ask it
// through.
var errSignalingNoImr = errors.New("IMR engine required for RFC 9615 signaling queries")

// queryCDSAtSignalingNames implements RFC 9615 authenticated bootstrap
// via signaling names. For each out-of-bailiwick NS, it queries CDS at
// _dsboot.<child>._signal.<ns> via IMR (DNSSEC-validated) and verifies
// consistency with direct CDS queries to the child NS.
// Returns the CDS RRset if all signaling queries agree, and whether every one
// of them validated; or an error. requireDnssec is the parent zone's delegation
// policy: with it, an answer that did not validate is an error.
func (scanner *Scanner) queryCDSAtSignalingNames(ctx context.Context, childZone string, nsRRset *core.RRset, directCDS *core.RRset, requireDnssec bool, scanLog *log.Logger) (*core.RRset, bool, error) {
	// Resolved at the first signaling name, not up front: a child whose
	// nameservers are all in bailiwick has no signaling name to ask, and that
	// answer does not depend on the IMR being up.
	var imr *Imr
	sl := signalingLookup{
		qtype:  dns.TypeCDS,
		prefix: signalPrefixDsboot,
		reown:  signalCopyAtChildOwner,
		query: func(ctx context.Context, name string, qtype uint16) (*ImrResponse, error) {
			if imr == nil {
				if imr = scanner.imr(); imr == nil {
					return nil, errSignalingNoImr
				}
			}
			return imr.ImrQuery(ctx, name, qtype, dns.ClassINET)
		},
	}
	answers := askSignalingNames(ctx, sl, childZone, nsRRset, scanLog)

	var signalingResults []*core.RRset
	allValidated := true
	for _, a := range answers {
		if errors.Is(a.err, errSignalingNoImr) {
			return nil, false, errSignalingNoImr
		}
		if a.err != nil {
			scanLog.Printf("queryCDSAtSignalingNames: %s: error querying %s: %v", childZone, a.name, a.err)
			return nil, false, fmt.Errorf("signaling query to %s failed: %v", a.name, a.err)
		}
		if a.copy == nil {
			scanLog.Printf("queryCDSAtSignalingNames: %s: no CDS at signaling name %s", childZone, a.name)
			return nil, false, fmt.Errorf("no CDS at signaling name %s", a.name)
		}
		if !a.resp.Validated {
			if requireDnssec {
				scanLog.Printf("queryCDSAtSignalingNames: %s: CDS at %s not DNSSEC-validated", childZone, a.name)
				return nil, false, fmt.Errorf("CDS at signaling name %s not DNSSEC-validated", a.name)
			}
			allValidated = false
		}
		signalingResults = append(signalingResults, a.copy)
	}

	if len(signalingResults) == 0 {
		// All NS are in-bailiwick: there is no signaling name, and the caller
		// decides what the policy leaves.
		scanLog.Printf("queryCDSAtSignalingNames: %s: no out-of-bailiwick NS, no signaling name to ask", childZone)
		return nil, false, nil
	}

	// Verify all signaling responses agree with each other
	for i := 1; i < len(signalingResults); i++ {
		changed, _, _ := core.RRsetDiffer(childZone, signalingResults[0].RRs, signalingResults[i].RRs, dns.TypeCDS, scanLog, scanner.Verbose, scanner.Debug)
		if changed {
			return nil, false, fmt.Errorf("signaling CDS responses differ between NS")
		}
	}

	// Verify signaling responses match direct CDS query
	if directCDS != nil && len(directCDS.RRs) > 0 {
		changed, _, _ := core.RRsetDiffer(childZone, signalingResults[0].RRs, directCDS.RRs, dns.TypeCDS, scanLog, scanner.Verbose, scanner.Debug)
		if changed {
			return nil, false, fmt.Errorf("signaling CDS does not match direct CDS query")
		}
		scanLog.Printf("queryCDSAtSignalingNames: %s: signaling CDS matches direct CDS from %d NS", childZone, len(signalingResults))
	}

	return signalingResults[0], allValidated, nil
}

// signalCopyAtChildOwner returns a copy of an RFC 9615 signaling RRset owned by
// the child, instead of by <prefix>.<child>._signal.<ns>: a CDS at _dsboot, or
// a KEY at _sig0key.
//
// The signaling copy is the same RRset published somewhere else, and everything
// downstream wants it at the child's owner:
//
//   - the agreement checks compare whole RRs through core.RRsetDiffer, and
//     dns.IsDuplicate compares Class, Rrtype and the OWNER NAME before it looks
//     at the RDATA. Left un-normalised, a signaling CDS never matches the apex
//     CDS however identical the key tag, algorithm and digest, so the check was
//     unsatisfiable and no via-ns bootstrap could complete (#688).
//   - the CDS -> DS conversion copies cds.Hdr.Name into the DS, which would put
//     the child's DS at the signaling name.
//
// Clone() first: the RRset may be held in the IMR cache, so renaming it in place
// would corrupt the cached entry for every other reader.
//
// The RRSIGs are dropped. They cover the signaling owner and cannot cover the
// re-owned records; whether the signaling copy validated has already been
// decided by the caller, from the IMR's answer.
func signalCopyAtChildOwner(rrset *core.RRset, childZone string) *core.RRset {
	if rrset == nil {
		return nil
	}
	owner := dns.Fqdn(childZone)
	out := rrset.Clone()
	out.Name = owner
	out.RRSIGs = nil
	for _, rr := range out.RRs {
		if rr != nil {
			rr.Header().Name = owner
		}
	}
	return out
}
