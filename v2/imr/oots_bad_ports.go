/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core/discovery"
)

// signalPortRefused reports whether a transport signal may not use port p:
// the bad-port list, which discovery keeps (discovery.PortRefused).
func signalPortRefused(p uint16) bool { return discovery.PortRefused(p) }

// withoutBadPorts is recs with each record whose port a signal may not use
// (signalPortRefused) taken as one about the nameserver itself on the
// default ports: as if its TargetName were "." and it had no port key. Each
// such record is logged at debug level. recs itself is not changed. It runs
// on records already honoured (honouredRecords): a record with a target that
// the path does not allow stays ignored whole, and does not come back as one
// about the nameserver itself.
func (imr *Imr) withoutBadPorts(server *cache.AuthServer, recs []ootsRecord) []ootsRecord {
	var out []ootsRecord
	for i, rec := range recs {
		if !signalPortRefused(rec.port) {
			if out != nil {
				out = append(out, rec)
			}
			continue
		}
		if out == nil {
			out = make([]ootsRecord, i, len(recs))
			copy(out, recs[:i])
		}
		imr.lgDns().Debug("transport signal: a port on the bad-port list refused; the nameserver itself on the default port",
			"servername", server.Name, "port", rec.port, "target", rec.target, "transports", MarshalTransport(rec.raw))
		rec.port, rec.target = 0, ""
		out = append(out, rec)
	}
	if out == nil {
		return recs
	}
	return out
}
