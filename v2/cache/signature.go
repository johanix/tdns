/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// SignatureByOneOf returns the first of rrset's signatures that one of keys
// made, that verifies and that is within its validity period at now, and the
// key that made it; or why there is none. Every signature is tried. Which keys
// may authenticate rrset is the caller's to decide: this says only that one of
// them signed it.
func SignatureByOneOf(rrset *core.RRset, keys []*dns.DNSKEY, now time.Time) (*dns.RRSIG, *dns.DNSKEY, error) {
	var why []string
	for _, rr := range rrset.RRSIGs {
		rrsig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		for _, key := range keys {
			// Verify checks these too; checked here so that only a key the
			// signature names is tried.
			if rrsig.KeyTag != key.KeyTag() || rrsig.Algorithm != key.Algorithm ||
				!core.EqualNames(rrsig.SignerName, key.Header().Name) {
				continue
			}
			if err := rrsig.Verify(key, rrset.RRs); err != nil {
				why = append(why, fmt.Sprintf("the RRSIG by key %d does not verify: %v", key.KeyTag(), err))
				continue
			}
			if !WithinValidityPeriod(rrsig.Inception, rrsig.Expiration, now) {
				why = append(why, fmt.Sprintf("the RRSIG by key %d is outside its validity period", key.KeyTag()))
				continue
			}
			return rrsig, key, nil
		}
	}
	if len(why) == 0 {
		tags := make([]string, 0, len(keys))
		for _, key := range keys {
			tags = append(tags, fmt.Sprint(key.KeyTag()))
		}
		return nil, nil, fmt.Errorf("no RRSIG by key %s", strings.Join(tags, " or "))
	}
	return nil, nil, errors.New(strings.Join(why, "; "))
}
