package tdns

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// DelegationPolicyConf is the YAML form of a named childsync.policies.*
// entry. Compiled to DelegationPolicy at config install.
type DelegationPolicyConf struct {
	Bootstrap DelegationBootstrapConf `yaml:"bootstrap" mapstructure:"bootstrap"`
}

// There is no allow-unvalidated-upload any more. In
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 the self-signed bootstrap
// UPDATE is the bootstrap mechanism itself (§"Bootstrapping the Child's
// Key"): a validly self-signed one for a delegated child is always stored as
// known and queued for validation, and the policy decides only which methods
// may validate it (mechanisms, require-dnssec) and whether an operator must
// (manual). A config that still sets the key is told so at load
// (deprecatedConfigKeys).
//
// mechanisms is the set of methods the receiver is willing to use. Which one
// applies to a child is not the policy's choice but follows from the child's
// DNSSEC status (selectChildKeyMethod): at-apex for a child with a DS, via-ns
// for one whose nameservers publish signaling records, unsigned otherwise.
// unsigned is the one method without DNSSEC, so listing it also takes
// require-dnssec: false.
type DelegationBootstrapConf struct {
	Mechanisms    []string                `yaml:"mechanisms" mapstructure:"mechanisms"`
	RequireDnssec *bool                   `yaml:"require-dnssec" mapstructure:"require-dnssec"`
	Manual        bool                    `yaml:"manual" mapstructure:"manual"`
	Retry         DelegationRetryConf     `yaml:"retry" mapstructure:"retry"`
	Unsigned      DelegationUnsignedConf  `yaml:"unsigned" mapstructure:"unsigned"`
	KnownKeys     DelegationKnownKeysConf `yaml:"known-keys" mapstructure:"known-keys"`
}

type DelegationRetryConf struct {
	MaxAttempts int           `yaml:"max-attempts" mapstructure:"max-attempts"`
	Interval    time.Duration `yaml:"interval" mapstructure:"interval"`
}

// DelegationUnsignedConf is how the unsigned method looks: rounds of queries
// to every nameserver, interval apart
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"When Child Zone Is
// Unsigned", modelled on RFC 8078 §3.3 "Accept after Delay").
type DelegationUnsignedConf struct {
	Rounds   int           `yaml:"rounds" mapstructure:"rounds"`
	Interval time.Duration `yaml:"interval" mapstructure:"interval"`
}

// DelegationKnownKeysConf bounds the child keys a parent zone holds known but
// not trusted: how many, and for how long
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Denial of Service").
type DelegationKnownKeysConf struct {
	Max      int           `yaml:"max" mapstructure:"max"`
	Lifetime time.Duration `yaml:"lifetime" mapstructure:"lifetime"`
}

// DelegationPolicy is the bound runtime policy: how a child's SIG(0) key
// becomes trusted. Empty Mechanisms means do not verify (locked-down), not
// today's VerifyChildKey default-fill.
type DelegationPolicy struct {
	Name             string
	Mechanisms       []string
	RequireDnssec    bool
	Manual           bool
	RetryMaxAttempts int
	RetryInterval    time.Duration
	// UnsignedRounds and UnsignedInterval: the unsigned method asks every
	// nameserver UnsignedRounds times, UnsignedInterval apart.
	UnsignedRounds   int
	UnsignedInterval time.Duration
	// KnownKeysMax is how many known (untrusted) child keys the parent zone
	// holds; a new one evicts the oldest. KnownKeysLifetime is how long one
	// is held before it is evicted.
	KnownKeysMax      int
	KnownKeysLifetime time.Duration
}

func DefaultDelegationPolicy() DelegationPolicy {
	return DelegationPolicy{
		Name:              "default",
		Mechanisms:        []string{"at-apex", "via-ns"},
		RequireDnssec:     true,
		Manual:            false,
		RetryMaxAttempts:  3,
		RetryInterval:     10 * time.Second,
		UnsignedRounds:    3,
		UnsignedInterval:  time.Hour,
		KnownKeysMax:      1000,
		KnownKeysLifetime: 7 * 24 * time.Hour,
	}
}

var (
	validParentMechanisms = map[string]bool{"at-apex": true, "via-ns": true, "unsigned": true}
	validChildMethods     = map[string]bool{"at-apex": true, "via-ns": true, "unsigned": true, "manual": true}
)

// renamedConfigTokens are bootstrap method tokens that have been renamed,
// and what they are now. A clean break: the old token is refused with a
// message naming the new one, never read as an alias, so that a config is
// fixed once rather than carried on in the old spelling.
var renamedConfigTokens = map[string]string{
	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 names the method of
	// §"When Child Nameservers Are In DNSSEC-signed Zones" via-ns.
	"at-ns": "via-ns",
}

func validateConfigTokens(tokens []string, allowed map[string]bool, what string) error {
	for _, t := range tokens {
		if now, ok := renamedConfigTokens[t]; ok {
			return fmt.Errorf("%s %q was renamed %q in draft-ietf-dnsop-delegation-mgmt-via-ddns-03; change it to %s",
				what, t, now, now)
		}
	}
	var bad []string
	for _, t := range tokens {
		if !allowed[t] {
			bad = append(bad, t)
		}
	}
	if len(bad) > 0 {
		var names []string
		for n := range allowed {
			names = append(names, n)
		}
		sort.Strings(names)
		return fmt.Errorf("unknown %s %q (allowed: %s)", what, bad, strings.Join(names, ", "))
	}
	return nil
}

func compileDelegationPolicies(raw map[string]DelegationPolicyConf) (map[string]DelegationPolicy, error) {
	out := make(map[string]DelegationPolicy, len(raw)+1)
	for name, conf := range raw {
		p, err := compileDelegationPolicy(name, conf)
		if err != nil {
			return nil, err
		}
		out[name] = p
	}
	if _, ok := out["default"]; !ok {
		out["default"] = DefaultDelegationPolicy()
	}
	return out, nil
}

func compileDelegationPolicy(name string, conf DelegationPolicyConf) (DelegationPolicy, error) {
	p := DefaultDelegationPolicy()
	p.Name = name
	if conf.Bootstrap.Mechanisms != nil {
		if err := validateConfigTokens(conf.Bootstrap.Mechanisms, validParentMechanisms, "bootstrap mechanism"); err != nil {
			return DelegationPolicy{}, fmt.Errorf("delegationpolicy %q: %w", name, err)
		}
		p.Mechanisms = conf.Bootstrap.Mechanisms
	}
	if conf.Bootstrap.RequireDnssec != nil {
		p.RequireDnssec = *conf.Bootstrap.RequireDnssec
	}
	// unsigned is the one method that validates nothing with DNSSEC
	// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"When Child Zone Is
	// Unsigned": NOT RECOMMENDED). It takes two settings to turn on, so that
	// a policy that requires DNSSEC cannot quietly list it.
	if p.hasMechanism("unsigned") && p.RequireDnssec {
		return DelegationPolicy{}, fmt.Errorf("delegationpolicy %q: bootstrap mechanism unsigned needs require-dnssec: false", name)
	}
	p.Manual = conf.Bootstrap.Manual
	// Non-positive values keep the defaults: zero is "unset", and a negative
	// count or interval has no meaning that is safe to act on.
	if conf.Bootstrap.Retry.MaxAttempts > 0 {
		p.RetryMaxAttempts = conf.Bootstrap.Retry.MaxAttempts
	}
	if conf.Bootstrap.Retry.Interval > 0 {
		p.RetryInterval = conf.Bootstrap.Retry.Interval
	}
	if conf.Bootstrap.Unsigned.Rounds > 0 {
		p.UnsignedRounds = conf.Bootstrap.Unsigned.Rounds
	}
	if conf.Bootstrap.Unsigned.Interval > 0 {
		p.UnsignedInterval = conf.Bootstrap.Unsigned.Interval
	}
	if conf.Bootstrap.KnownKeys.Max > 0 {
		p.KnownKeysMax = conf.Bootstrap.KnownKeys.Max
	}
	if conf.Bootstrap.KnownKeys.Lifetime > 0 {
		p.KnownKeysLifetime = conf.Bootstrap.KnownKeys.Lifetime
	}
	return p, nil
}

// allowsUnsigned reports whether the policy lets the unsigned method validate
// a child's key. compileDelegationPolicy refuses unsigned with require-dnssec
// set; the second condition keeps a policy built some other way to the same
// rule.
func (p DelegationPolicy) allowsUnsigned() bool {
	return p.hasMechanism("unsigned") && !p.RequireDnssec
}

// sameMethods reports whether p and o enable the same validation methods,
// and are both manual or both not.
func (p DelegationPolicy) sameMethods(o DelegationPolicy) bool {
	if p.Manual != o.Manual {
		return false
	}
	for _, m := range []string{sig0MethodAtApex, sig0MethodViaNs, sig0MethodUnsigned} {
		if p.usesMethod(m) != o.usesMethod(m) {
			return false
		}
	}
	return true
}

// usesMethod reports whether the policy enables validation method m, one of
// at-apex, via-ns and unsigned.
func (p DelegationPolicy) usesMethod(m string) bool {
	switch m {
	case sig0MethodAtApex:
		return p.hasMechanism("at-apex")
	case sig0MethodViaNs:
		return p.hasMechanism("via-ns")
	case sig0MethodUnsigned:
		return p.allowsUnsigned()
	}
	return false
}

// automaticBootstrap reports whether a child key is ever promoted to trusted
// without an operator: some method is enabled and manual is not set.
func (p DelegationPolicy) automaticBootstrap() bool {
	return !p.Manual && len(p.Mechanisms) > 0
}

func compileChildBootstrapMethods(methods []string) ([]string, error) {
	if methods == nil {
		// Both secure automatic methods. via-ns is filtered back out per zone
		// when this server cannot publish the child's KEY at any of its NS
		// signal names (childBootstrapMethods), so listing it here costs a
		// zone that cannot use it nothing.
		return []string{"at-apex", "via-ns"}, nil
	}
	if err := validateConfigTokens(methods, validChildMethods, "parentsync.update.bootstrap.methods"); err != nil {
		return nil, err
	}
	return methods, nil
}

// CompileDelegationSyncPolicies validates and compiles a delegationsync block's
// named policies and its child bootstrap-method list WITHOUT installing
// anything. It returns the compiled policy set (always carrying "default") and
// the resolved child methods.
//
// Exported for one reason: `tdns-cli config check` has to predict, offline,
// whether the daemon will accept this config. Reimplementing the rules there
// would put a second copy of them one edit away from disagreeing with the
// server — the exact drift the single-typed-reader contract on this block
// exists to prevent. SetDelegationSyncConfig is the installing caller; the CLI
// is the read-only one.
func CompileDelegationSyncPolicies(cs ChildSyncConf, ps ParentSyncConf) (map[string]DelegationPolicy, []string, error) {
	compiled, err := compileDelegationPolicies(cs.Policies)
	if err != nil {
		return nil, nil, err
	}
	methods, err := compileChildBootstrapMethods(ps.Update.Bootstrap.Methods)
	if err != nil {
		return nil, nil, err
	}
	if _, err := compileReportChannel(ps.Update.ReportChannel); err != nil {
		return nil, nil, err
	}
	return compiled, methods, nil
}

// DelegationPolicyResolves reports whether a zone's `delegationpolicy:` value
// binds in the given compiled set. Empty means "omitted", which binds
// "default"; anything else must name a policy or the daemon quarantines the
// zone (plan §4.3). Callers pass the map from CompileDelegationSyncPolicies so
// the empty-means-default rule has one home.
func DelegationPolicyResolves(compiled map[string]DelegationPolicy, name string) bool {
	_, ok := compiled[delegationPolicyName(name)]
	return ok
}

// delegationPolicyName normalises a zone's `delegationpolicy:` value: omitted
// binds "default". The one home for that rule -- both the runtime lookup and
// the offline config-check resolution go through it.
func delegationPolicyName(name string) string {
	if name == "" {
		return "default"
	}
	return name
}

func lookupDelegationPolicy(name string) (DelegationPolicy, bool) {
	name = delegationPolicyName(name)
	if p, ok := ChildSyncConfig().CompiledPolicies[name]; ok {
		return p, true
	}
	if name == "default" {
		return DefaultDelegationPolicy(), true
	}
	return DelegationPolicy{}, false
}

func bindDelegationPolicy(zconf *ZoneConf) (*DelegationPolicy, error) {
	name := zconf.DelegationPolicy
	p, ok := lookupDelegationPolicy(name)
	if !ok {
		return nil, fmt.Errorf("unknown delegationpolicy %q", name)
	}
	return &p, nil
}

func compiledDefaultDelegationPolicy() DelegationPolicy {
	p, _ := lookupDelegationPolicy("default")
	return p
}

func (zd *ZoneData) boundDelegationPolicy() DelegationPolicy {
	if zd != nil && zd.DelegationPolicy != nil {
		return *zd.DelegationPolicy
	}
	return compiledDefaultDelegationPolicy()
}

// rebindLiveDelegationPolicies copies the freshly compiled policy of the same
// name onto every serving zone. bindDelegationPolicy stores a snapshot, so a
// config reload that only swaps CompiledPolicies would otherwise leave
// verification, upload gates, and SVCB advertisement on the old copy until
// ParseZones ran.
func rebindLiveDelegationPolicies() {
	for _, zd := range Zones.Items() {
		if zd == nil || zd.DelegationPolicy == nil {
			continue
		}
		name := zd.DelegationPolicy.Name
		p, ok := lookupDelegationPolicy(name)
		if !ok {
			lgConfig.Warn("delegationpolicy gone after reload; keeping previous snapshot",
				"zone", zd.ZoneName, "policy", name)
			continue
		}
		cp := p
		zd.DelegationPolicy = &cp
	}
}

func parentDelegationPolicy(childZone string) DelegationPolicy {
	parent := FindParentZone(childZone)
	if parent == nil {
		return compiledDefaultDelegationPolicy()
	}
	return parent.boundDelegationPolicy()
}

// BootstrapSVCBMethods is the advertisement of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing Supported
// Bootstrap Methods": what the parent claims on the wire, as mnemonics, in a
// fixed order. Empty means publish no bootstrap SVCB.
//
// Every method the policy enables. It used to be either the DNSSEC methods or
// "unsigned", by require-dnssec; the receiver now uses the DNSSEC methods
// whatever require-dnssec says, and unsigned only when it is listed
// (allowsUnsigned), so the either-or advertised a method it would not use and
// left out ones it would.
//
// Under manual no automatic method runs (automaticBootstrap): every key stays
// known until an operator trusts it. So manual is then the one method
// advertised; listing the automatic ones beside it would tell a child to
// publish its key for a validation that never happens.
func (p DelegationPolicy) BootstrapSVCBMethods() []string {
	if p.Manual {
		return []string{"manual"}
	}
	var out []string
	for _, m := range []string{"at-apex", "via-ns"} {
		if p.hasMechanism(m) {
			out = append(out, m)
		}
	}
	if p.allowsUnsigned() {
		out = append(out, "unsigned")
	}
	return out
}
