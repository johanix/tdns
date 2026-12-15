/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Zone transfer, NOTIFY, TSIG and the address ACLs live in v2/xfr, so that a
 * program can embed them without the rest of tdns. These are the names tdns/v2
 * has always used for them.
 */
package tdns

import (
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

func init() {
	xfr.SetLoggers(lg, lgDns, lgConfig)
}

type (
	OwnerData          = xfr.OwnerData
	RRTypeStore        = xfr.RRTypeStore
	Ixfr               = xfr.Ixfr
	PeerConf           = xfr.PeerConf
	AclEntry           = xfr.AclEntry
	TLSIdentity        = xfr.TLSIdentity
	ZoneStore          = xfr.ZoneStore
	NotifyRequest      = xfr.NotifyRequest
	NotifyResponse     = xfr.NotifyResponse
	NotifyTracker      = xfr.NotifyTracker
	NotifyTargetStatus = xfr.NotifyTargetStatus

	ixfrStep               = xfr.IxfrStep
	signedKey              = xfr.SignedKey
	ixfrOutcome            = xfr.IxfrOutcome
	notifyAttempt          = xfr.NotifyAttempt
	peerConfigError        = xfr.PeerConfigError
	tsigSignResponseWriter = xfr.TsigSignResponseWriter
	xfrRcodeError          = xfr.RcodeError
	transferCapError       = xfr.CapError
)

const (
	XfrZone = xfr.XfrZone
	MapZone = xfr.MapZone

	NOKEY   = xfr.NOKEY
	BLOCKED = xfr.BLOCKED

	TransportDo53 = xfr.TransportDo53
	TransportDoT  = xfr.TransportDoT

	TLSAuthPin  = xfr.TLSAuthPin
	TLSAuthDANE = xfr.TLSAuthDANE
	TLSAuthPKIX = xfr.TLSAuthPKIX

	MechPrefix  = xfr.MechPrefix
	MechTsig    = xfr.MechTsig
	MechTLSPin  = xfr.MechTLSPin
	MechTLSPkix = xfr.MechTLSPkix
	MechTLSDane = xfr.MechTLSDane
	MechAny     = xfr.MechAny

	DefaultNotifyRetries       = xfr.DefaultNotifyRetries
	DefaultNotifyRetryInterval = xfr.DefaultNotifyRetryInterval

	ixfrUpToDate = xfr.IxfrUpToDate
	ixfrDelta    = xfr.IxfrDelta
	ixfrFullZone = xfr.IxfrFullZone

	safeMessageSize   = xfr.SafeMessageSize
	dnsHeaderSize     = xfr.DNSHeaderSize
	notifyTsigMACRoom = xfr.NotifyTsigMACRoom
	tsigFudge         = xfr.TsigFudge
	dnsMaxMessageSize = dns.MaxMsgSize
	maxRRsetSize      = xfr.MaxRRsetSize
)

var (
	nameLen            = xfr.NameLen
	recordsSize        = xfr.RecordsSize
	signatureRoom      = xfr.SignatureRoom
	servedSize         = xfr.ServedSize
	oversizeRRsets     = xfr.OversizeRRsets
	oversizeText       = xfr.OversizeText
	messageOverhead    = xfr.MessageOverhead
	ZoneStoreToString  = xfr.ZoneStoreToString
	NewRRTypeStore     = xfr.NewRRTypeStore
	NewOwnerData       = xfr.NewOwnerData
	ValidateIPSpec     = xfr.ValidateIPSpec
	NewNotifyTracker   = xfr.NewNotifyTracker
	TsigSigningHandler = xfr.TsigSigningHandler
	StampTsigForPeer   = xfr.StampTsigForPeer
	IsIxfr             = xfr.IsIxfr

	SPKISHA256              = xfr.SPKISHA256
	VerifyCertAgainstTlsaRR = xfr.VerifyCertAgainstTlsaRR
	validatePeerXoT         = xfr.ValidatePeerXoT
	checkPEMCertFile        = xfr.CheckPEMCertFile

	matchACL                = xfr.MatchACL
	ipSpecMatch             = xfr.IPSpecMatch
	peerIP                  = xfr.PeerIP
	checkInboundTSIG        = xfr.CheckInboundTSIG
	signResponseLikeRequest = xfr.SignResponseLikeRequest
	errTsigUnverified       = xfr.ErrTSIGUnverified

	defaultPortForPeer  = xfr.DefaultPortForPeer
	peerUsesDoT         = xfr.PeerUsesDoT
	transportLabel      = xfr.TransportLabel
	exchangeCancellable = xfr.ExchangeCancellable
	pickTransferSrc     = xfr.PickTransferSrc
	bindClientSrc       = xfr.BindClientSrc
	dialTransferConn    = xfr.DialTransferConn
	drainRemainder      = xfr.DrainRemainder
	clarifyXfrError     = xfr.ClarifyError

	serialNewer             = xfr.SerialNewer
	computeZoneDelta        = xfr.ComputeZoneDelta
	computeZoneDeltaBounded = xfr.ComputeZoneDeltaBounded
	sharesOwnerStorage      = xfr.SharesOwnerStorage
	ownerTypes              = xfr.OwnerTypes
	ownerNsec               = xfr.OwnerNsec
	ownerRRset              = xfr.OwnerRRset
	rrDiff                  = xfr.RRDiff
	rrsetEqual              = xfr.RRsetEqual

	cloneRRset            = xfr.CloneRRset
	parseIxfrDeltas       = xfr.ParseIxfrDeltas
	ixfrTargetSerial      = xfr.IxfrTargetSerial
	countIxfrRRs          = xfr.CountIxfrRRs
	ixfrTouchedOwners     = xfr.IxfrTouchedOwners
	removeExact           = xfr.RemoveExact
	containsRR            = xfr.ContainsRR
	applyIxfrSteps        = xfr.ApplyIxfrSteps
	applyIxfrRemove       = xfr.ApplyIxfrRemove
	applyIxfrAdd          = xfr.ApplyIxfrAdd
	checkSignaturesIntact = xfr.CheckSignaturesIntact
	replaceApexSOA        = xfr.ReplaceApexSOA

	dropOversizedNotifySOA   = xfr.DropOversizedNotifySOA
	writeTsigErrorResponse   = xfr.WriteTsigErrorResponse
	validNotifyRetries       = xfr.ValidNotifyRetries
	parseNotifyRetryInterval = xfr.ParseNotifyRetryInterval
	snapshotMapFromData      = xfr.SnapshotData
)
