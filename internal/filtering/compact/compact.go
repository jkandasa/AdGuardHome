// Package compact contains a filtering-rule engine that needs little memory.  It
// keeps plain domain and hosts rules in compact indexes on disk, and only the
// remaining ones in urlfilter.
//
// This package must not import package filtering, which uses it.
package compact

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"runtime/debug"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact/domainindex"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// List is a filtering-rule list.
type List struct {
	// FilePath is the path to the file with the rules.  It is only used if Data
	// is empty.  A missing file is an empty list.
	FilePath string

	// Data is the text of the rules.
	Data []byte

	// ID is the identifier of the list.  It must be unique among the allowlists
	// and among the blocklists.
	ID rules.ListID
}

// Config is the configuration for [New].
type Config struct {
	// Logger is used to log the results of compiling.  It must not be nil.
	Logger *slog.Logger

	// TmpDir is the directory for the indexes and temporary files.  It is
	// created if necessary.  If it is empty or not writable, the data is kept in
	// memory.
	//
	// It should not be the system-wide directory, which is often in memory.
	TmpDir string

	// Allow and Block are the allowlists and the blocklists.
	Allow []List
	Block []List
}

// Engine matches DNS requests against filtering rules.  It is safe for
// concurrent use, except for Close.
type Engine struct {
	block *ruleSet
	allow *ruleSet
}

// ruleSet are the compiled rules of the blocklists or of the allowlists.
type ruleSet struct {
	// index contains plain domain and hosts rules.  It may be nil.
	index *domainindex.Index

	// storage and engine contain all other rules.
	storage *filterlist.RuleStorage
	engine  *urlfilter.DNSEngine
}

// RemoveTemp removes the temporary files that a crashed process may have left in
// dir.  It must not be called while an engine is being created.
func RemoveTemp(dir string) (err error) {
	err = domainindex.RemoveTemp(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	return err
}

// New compiles the lists into a new engine.  c must not be nil and must be
// valid.
func New(ctx context.Context, c *Config) (e *Engine, err error) {
	if c.TmpDir != "" {
		// Ignore the error, since the attempt to create a file reports it.
		_ = os.MkdirAll(c.TmpDir, aghos.DefaultPermDir)
	}

	block, blockFileErr, err := newRuleSet(ctx, c.Logger, c.Block, c.TmpDir)
	if err != nil {
		return nil, fmt.Errorf("compiling blocklists: %w", err)
	}

	allow, allowFileErr, err := newRuleSet(ctx, c.Logger, c.Allow, c.TmpDir)
	if err != nil {
		return nil, errors.WithDeferred(
			fmt.Errorf("compiling allowlists: %w", err),
			block.Close(),
		)
	}

	if fileErr := cmp.Or(blockFileErr, allowFileErr); fileErr != nil {
		c.Logger.WarnContext(
			ctx,
			"cannot use files for filtering rules; keeping them in memory, which takes much "+
				"more of it; check permissions and free space",
			"dir", c.TmpDir,
			slogutil.KeyError, fileErr,
		)
	}

	e = &Engine{
		block: block,
		allow: allow,
	}

	s := e.Stats()
	c.Logger.InfoContext(
		ctx,
		"compiled filtering rules",
		"block_simple", s.BlockSimple,
		"block_engine", s.BlockOther,
		"allow_simple", s.AllowSimple,
		"allow_engine", s.AllowOther,
		"index_bytes", block.index.Size()+allow.index.Size(),
		"block_index_on_disk", block.index.IsFileBacked(),
	)

	return e, nil
}

// newRuleSet compiles lists.  See [compileLists] about tmpDir and fileErr.
func newRuleSet(
	ctx context.Context,
	logger *slog.Logger,
	lists []List,
	tmpDir string,
) (s *ruleSet, fileErr, err error) {
	other, index, fileErr, err := compileLists(ctx, logger, lists, tmpDir)
	if err != nil {
		// Don't wrap the error, because it's informative enough as is.
		return nil, nil, err
	}

	storage, err := filterlist.NewRuleStorage(other)
	if err != nil {
		return nil, nil, errors.WithDeferred(
			fmt.Errorf("creating rule storage: %w", err),
			index.Close(),
		)
	}

	// Release the memory used for compiling before allocating the engine.
	debug.FreeOSMemory()

	return &ruleSet{
		index:   index,
		storage: storage,
		engine:  urlfilter.NewDNSEngine(storage),
	}, fileErr, nil
}

// Close releases the resources of s.
func (s *ruleSet) Close() (err error) {
	return errors.Join(s.storage.Close(), s.index.Close())
}

// Close releases the resources of e.  e must not be used after that, but the
// previously returned matches remain valid.
func (e *Engine) Close() (err error) {
	return errors.Join(e.block.Close(), e.allow.Close())
}

// Stats are the numbers of rules in an engine.
type Stats struct {
	// AllowSimple and BlockSimple are the numbers of rules in the indexes.
	AllowSimple int
	BlockSimple int

	// AllowOther and BlockOther are the numbers of rules in urlfilter.
	AllowOther uint64
	BlockOther uint64
}

// Stats returns the numbers of rules in e.
func (e *Engine) Stats() (s Stats) {
	return Stats{
		AllowSimple: e.allow.index.Len(),
		BlockSimple: e.block.index.Len(),
		AllowOther:  e.allow.engine.RulesCount(),
		BlockOther:  e.block.engine.RulesCount(),
	}
}

// Match is the result of matching a request.
type Match struct {
	// Other is the result from urlfilter.  If it is not nil, it is the one to
	// use, and the other fields are not set.
	Other *urlfilter.DNSResult

	// Rules are the matched simple rules.  They don't refer to the engine.
	Rules []Rule

	// Allow is true if the request must not be blocked.
	Allow bool
}

// Rule is a matched simple rule.
type Rule struct {
	// Text is the normalized text of the rule.
	Text string

	// IP is the address to respond with.  It is only set for the hosts rules
	// that apply to the type of the request.
	IP netip.Addr

	// ListID is the identifier of the list with the rule.
	ListID rules.ListID
}

// MatchAllow matches req against the allowlists.  Any match is an allow,
// including rules written without "@@", because membership in the allowlist is
// what makes them exceptions.  ok is false if there is no match.
func (e *Engine) MatchAllow(req *urlfilter.DNSRequest) (m Match, ok bool) {
	res, ok := e.allow.engine.MatchRequest(req)
	if ok {
		return Match{Other: res}, true
	}

	index := e.allow.index
	for _, exception := range []bool{true, false} {
		var r domainindex.Rule
		r, ok = index.MatchDomain(req.Hostname, exception)
		if ok {
			return domainMatch(r, true), true
		}
	}

	hosts := index.MatchHosts(req.Hostname)
	if len(hosts) == 0 {
		return Match{}, false
	}

	return Match{
		Rules: hostsRules(hosts[:1], false),
		Allow: true,
	}, true
}

// MatchOther matches req against the rules of the blocklists that are not
// simple.  The results must be passed to [Engine.MatchBlock].  It is separate,
// because $dnsrewrite rules are applied first, even if protection is disabled.
func (e *Engine) MatchOther(req *urlfilter.DNSRequest) (res *urlfilter.DNSResult, matched bool) {
	return e.block.engine.MatchRequest(req)
}

// MatchBlock matches req against the blocklists.  res and matched must be the
// results of [Engine.MatchOther] for the same request.  ok is false if there is
// no match.
//
// Plain domain exceptions beat plain domain blocks.  Hosts rules apply only when
// no domain rule matched, which is the urlfilter order.
func (e *Engine) MatchBlock(
	req *urlfilter.DNSRequest,
	res *urlfilter.DNSResult,
	matched bool,
) (m Match, ok bool) {
	basic := res.NetworkRule
	if basic != nil && basic.IsOptionEnabled(rules.OptionImportant) {
		return Match{Other: res}, true
	}

	index, host := e.block.index, req.Hostname
	if r, isAllowed := index.MatchDomain(host, true); isAllowed {
		return domainMatch(r, true), true
	}

	// A plain domain rule has no modifiers.  Any basic rule that stayed in
	// urlfilter, allow or block, outranks it: $important was handled above, and
	// a whitelist or a modified rule ($dnstype, $client, …) beats a plain domain
	// block.
	if basic != nil {
		return Match{Other: res}, true
	}

	if r, isBlocked := index.MatchDomain(host, false); isBlocked {
		return domainMatch(r, false), true
	}

	if hosts := index.MatchHosts(host); len(hosts) > 0 {
		// Some hosts rules are not supported by the index, for example the ones
		// with IPv6 zones.
		hosts = appendHosts(hosts, res.HostRulesV4)
		hosts = appendHosts(hosts, res.HostRulesV6)

		return Match{Rules: hostsRulesForType(req.DNSType, hosts)}, true
	}

	if matched {
		return Match{Other: res}, true
	}

	return Match{}, false
}

// appendHosts appends the converted rules to hosts.
func appendHosts(hosts []domainindex.Host, rs []*rules.HostRule) (res []domainindex.Host) {
	for _, r := range rs {
		hosts = append(hosts, domainindex.Host{
			Text:   r.Text(),
			IP:     r.IP,
			ListID: r.GetFilterListID(),
		})
	}

	return hosts
}

// domainMatch returns a match for one simple domain rule.
func domainMatch(r domainindex.Rule, allow bool) (m Match) {
	return Match{
		Rules: []Rule{{
			Text:   r.Text,
			ListID: r.ListID,
		}},
		Allow: allow,
	}
}

// hostsRulesForType returns the rules from hosts, which must not be empty, for
// qtype.  Addresses are attached only for the matching address family.  Other
// query types are still blocked, and the first IPv4 rule is reported when there
// is one.
func hostsRulesForType(qtype uint16, hosts []domainindex.Host) (res []Rule) {
	var v4, v6 []domainindex.Host
	for _, h := range hosts {
		if h.IP.Is4() {
			v4 = append(v4, h)
		} else {
			v6 = append(v6, h)
		}
	}

	switch {
	case qtype == dns.TypeA && len(v4) > 0:
		return hostsRules(v4, true)
	case qtype == dns.TypeAAAA && len(v6) > 0:
		return hostsRules(v6, true)
	case len(v4) > 0:
		return hostsRules(v4[:1], false)
	default:
		return hostsRules(v6[:1], false)
	}
}

// hostsRules converts hosts into rules.  withIP attaches their addresses.
func hostsRules(hosts []domainindex.Host, withIP bool) (res []Rule) {
	res = make([]Rule, len(hosts))
	for i, h := range hosts {
		res[i] = Rule{
			Text:   h.Text,
			ListID: h.ListID,
		}
		if withIP {
			res[i].IP = h.IP
		}
	}

	return res
}
