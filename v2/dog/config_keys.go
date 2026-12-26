/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"fmt"
	"sort"
	"strings"
)

// SnakeCaseConfigKeys lists every config key that was spelled with underscores
// before the 2026-08-27 rename to hyphens. Kept as data so the migration
// advice below cannot drift from the rename itself.
//
// This registry is not cosmetic. Config is loaded through viper, which
// silently ignores a key it cannot map -- the same failure that left
// trust-anchor-ds parsing to "" for as long as it lacked a mapstructure tag.
// Without an entry here, an operator whose config still says
// "propagation-delay:" would get no error, no warning, and a rollover engine
// quietly running on defaults.
var SnakeCaseConfigKeys = []string{
	"address_family",
	"catalog_members",
	"catalog_zones",
	"check_interval",
	"config_file",
	"config_groups",
	"dnskey_query_transport",
	"failure_threshold",
	"first_failure",
	"group_prefixes",
	"jitter_fraction",
	"lame_delegation",
	"large_algorithms",
	"max_failure",
	"max_failures",
	"max_served",
	"meta_groups",
	"outbound_soa_serial",
	"probe_interval",
	"propagation_delay",
	"query_budget",
	"require_dnssec_validation",
	"retry_after_failure",
	"routing_failure",
	"signing_groups",
	"split_algorithms",
	"standby_ksk_count",
	"standby_zsk_count",
	"suspect_duration",
	"transfer_src",
	"trust_anchor_dnskey",
	"trust_anchor_file",
	"trust_anchor_ds",
	"tsig_key",
	"upgrade_indirect_cache_hits",
	"window_duration",
}

// SnakeCaseKeysIn walks a decoded YAML tree and returns, as dotted paths, any
// key still using a pre-2026-08-27 snake_case spelling.
//
// deprecatedConfigKeys only ever sees the decoder's unused-key list, so it
// covers the main config load and nothing else. A file read by a plain
// yaml.Unmarshal -- the offline `dnssec policy validate --file` path, and the
// IMR config that dog reads for trust anchors -- drops a renamed key in
// silence. For an allowlist like split-algorithms that means reporting a
// perfectly good configuration as broken; for a trust anchor it means falling
// through to the compiled-in IANA root keys and calling every other root
// bogus. Driven off the same SnakeCaseConfigKeys list so no two loaders can
// disagree about what an old spelling is.
func SnakeCaseKeysIn(node any, path string) []string {
	old := make(map[string]bool, len(SnakeCaseConfigKeys))
	for _, k := range SnakeCaseConfigKeys {
		old[k] = true
	}
	var found []string
	var walk func(any, string)
	walk = func(n any, at string) {
		switch v := n.(type) {
		case map[string]any:
			for k, child := range v {
				here := k
				if at != "" {
					here = at + "." + k
				}
				if old[strings.ToLower(k)] {
					found = append(found, here)
				}
				walk(child, here)
			}
		case []any:
			for _, child := range v {
				walk(child, at)
			}
		}
	}
	walk(node, path)
	sort.Strings(found)
	return found
}

// SnakeCaseKeyAdvice renders the migration advice for keys found by
// SnakeCaseKeysIn, naming each new spelling.
func SnakeCaseKeyAdvice(keys []string) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		leaf := k
		if i := strings.LastIndex(k, "."); i >= 0 {
			leaf = k[i+1:]
		}
		parts = append(parts, fmt.Sprintf("%s (now %s)", k, strings.ReplaceAll(leaf, "_", "-")))
	}
	return strings.Join(parts, ", ") + " — config keys use hyphens, not underscores (2026-08-27)"
}
