package filtering

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"

	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/domainindex"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// compactEngine is a [ruleEngine] that keeps plain domain and hosts rules in
// compact indexes on disk, and only the remaining ones in urlfilter.
type compactEngine struct {
	// flt is used for its logger and for converting urlfilter results.
	flt *DNSFilter

	block *compactRules
	allow *compactRules
}

// compactRules are the compiled rules of the blocklists or of the allowlists.
type compactRules struct {
	// index contains plain domain and hosts rules.  It may be nil.
	index *domainindex.Index

	// storage and engine contain all other rules.
	storage *filterlist.RuleStorage
	engine  *urlfilter.DNSEngine
}

// newCompactEngineBuilder returns a function that builds compact engines.
func (d *DNSFilter) newCompactEngineBuilder(ctx context.Context) (b engineBuilder) {
	if d.conf.DataDir != "" {
		err := domainindex.RemoveTemp(filepath.Join(d.conf.DataDir, filterDir))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			d.logger.WarnContext(ctx, "removing old temporary files", slogutil.KeyError, err)
		}
	}

	return d.newCompactEngine
}

// newCompactEngine is an [engineBuilder] for compact engines.
func (d *DNSFilter) newCompactEngine(
	ctx context.Context,
	allowFilters []Filter,
	blockFilters []Filter,
) (e ruleEngine, err error) {
	// Keep temporary files next to the filters, since the system-wide directory
	// for them is often in memory.
	tmpDir := ""
	if d.conf.DataDir != "" {
		tmpDir = filepath.Join(d.conf.DataDir, filterDir)

		// Ignore the error, since the attempt to create a file reports it.
		_ = os.MkdirAll(tmpDir, aghos.DefaultPermDir)
	}

	block, blockFileErr, err := newCompactRules(blockFilters, tmpDir)
	if err != nil {
		return nil, fmt.Errorf("compiling block filters: %w", err)
	}

	allow, allowFileErr, err := newCompactRules(allowFilters, tmpDir)
	if err != nil {
		return nil, errors.WithDeferred(
			fmt.Errorf("compiling allow filters: %w", err),
			block.Close(),
		)
	}

	if fileErr := cmp.Or(blockFileErr, allowFileErr); fileErr != nil {
		d.logger.WarnContext(
			ctx,
			"cannot use files for filtering rules; keeping them in memory, which takes much "+
				"more of it; check permissions and free space",
			"dir", tmpDir,
			slogutil.KeyError, fileErr,
		)
	}

	d.logger.InfoContext(
		ctx,
		"compiled filtering rules",
		"block_simple", block.index.Len(),
		"block_engine", block.engine.RulesCount(),
		"allow_simple", allow.index.Len(),
		"allow_engine", allow.engine.RulesCount(),
		"index_bytes", block.index.Size()+allow.index.Size(),
		"block_index_on_disk", block.index.IsFileBacked(),
	)

	return &compactEngine{
		flt:   d,
		block: block,
		allow: allow,
	}, nil
}

// newCompactRules compiles filters.  See [compileFilters] about tmpDir and
// fileErr.
func newCompactRules(filters []Filter, tmpDir string) (r *compactRules, fileErr, err error) {
	lists, index, fileErr, err := compileFilters(filters, tmpDir)
	if err != nil {
		// Don't wrap the error, because it's informative enough as is.
		return nil, nil, err
	}

	storage, err := filterlist.NewRuleStorage(lists)
	if err != nil {
		return nil, nil, errors.WithDeferred(
			fmt.Errorf("creating rule storage: %w", err),
			index.Close(),
		)
	}

	// Release the memory used for compiling before allocating the engine.
	debug.FreeOSMemory()

	return &compactRules{
		index:   index,
		storage: storage,
		engine:  urlfilter.NewDNSEngine(storage),
	}, fileErr, nil
}

// Close releases the resources of r.
func (r *compactRules) Close() (err error) {
	return errors.Join(r.storage.Close(), r.index.Close())
}

// type check
var _ ruleEngine = (*compactEngine)(nil)

// Close implements the [ruleEngine] interface for *compactEngine.
func (e *compactEngine) Close() (err error) {
	return errors.Join(e.block.Close(), e.allow.Close())
}

// match implements the [ruleEngine] interface for *compactEngine.
func (e *compactEngine) match(
	ctx context.Context,
	req *urlfilter.DNSRequest,
	protectionEnabled bool,
) (res Result, err error) {
	if protectionEnabled {
		var ok bool
		res, ok, err = e.matchAllow(ctx, req)
		if err != nil || ok {
			return res, err
		}
	}

	dnsres, matched := e.block.engine.MatchRequest(req)

	// Check DNS rewrites first.  They apply even if protection is disabled.
	res = e.flt.processDNSResultRewrites(dnsres, req.Hostname)
	if res.Reason != NotFilteredNotFound {
		return res, nil
	}

	if !protectionEnabled {
		return Result{}, nil
	}

	return e.matchBlock(ctx, req.Hostname, req.DNSType, dnsres, matched), nil
}

// matchAllow applies whitelist filters.  A match here is an allow, including
// rules written without "@@", because membership in the allowlist is what
// makes them exceptions.
func (e *compactEngine) matchAllow(
	ctx context.Context,
	req *urlfilter.DNSRequest,
) (res Result, ok bool, err error) {
	host := req.Hostname
	dnsres, matched := e.allow.engine.MatchRequest(req)
	if matched {
		res, err = e.flt.matchHostProcessAllowList(ctx, host, dnsres)

		return res, true, err
	}

	if rule, matched := e.allow.index.MatchDomain(host, true); matched {
		res = domainResult(rule, true)
		e.logMatched(ctx, host, res.Rules)

		return res, true, nil
	}

	if rule, matched := e.allow.index.MatchDomain(host, false); matched {
		res = domainResult(rule, true)
		e.logMatched(ctx, host, res.Rules)

		return res, true, nil
	}

	hosts := e.allow.index.MatchHosts(host)
	if len(hosts) == 0 {
		return Result{}, false, nil
	}

	res = Result{
		Rules: []*ResultRule{{
			Text:         hosts[0].Text,
			FilterListID: rulelist.APIID(hosts[0].ListID),
		}},
		Reason: NotFilteredAllowList,
	}
	e.logMatched(ctx, host, res.Rules)

	return res, true, nil
}

// matchBlock applies blocklist rules.  $important rules and $dnsrewrite rules
// are left to urlfilter, which has already been consulted by the caller.
// Plain domain exceptions beat plain domain blocks.  Hosts-file rules apply
// only when no domain rule matched, which is the urlfilter order.
func (e *compactEngine) matchBlock(
	ctx context.Context,
	host string,
	qtype uint16,
	dnsres *urlfilter.DNSResult,
	matchedEngine bool,
) (res Result) {
	basic := dnsres.NetworkRule
	if basic != nil && basic.IsOptionEnabled(rules.OptionImportant) {
		return e.finishEngineResult(ctx, host, qtype, dnsres)
	}

	// A matching $replace rule suppresses every basic network rule in
	// urlfilter, including rules that now live in the domain index.
	replaced := hasReplaceRule(dnsres)

	if !replaced {
		if rule, ok := e.block.index.MatchDomain(host, true); ok {
			res = domainResult(rule, true)
			e.logMatched(ctx, host, res.Rules)

			return res
		}
	}

	// A plain "||domain^" rule has no modifiers.  Any basic rule that stayed on
	// the engine, allow or block, outranks it: $important was handled above,
	// and a whitelist or a modified rule ($dnstype, $client, …) beats a plain
	// domain block.
	if basic != nil {
		return e.finishEngineResult(ctx, host, qtype, dnsres)
	}

	if !replaced {
		if rule, ok := e.block.index.MatchDomain(host, false); ok {
			res = domainResult(rule, false)
			e.logMatched(ctx, host, res.Rules)

			return res
		}
	}

	if hosts := e.block.index.MatchHosts(host); len(hosts) > 0 {
		res = hostsResult(qtype, hosts)
		e.logMatched(ctx, host, res.Rules)

		return res
	}

	if matchedEngine {
		return e.finishEngineResult(ctx, host, qtype, dnsres)
	}

	return Result{}
}

// finishEngineResult converts a urlfilter result and logs it.
func (e *compactEngine) finishEngineResult(
	ctx context.Context,
	host string,
	qtype uint16,
	dnsres *urlfilter.DNSResult,
) (res Result) {
	res = e.flt.matchHostProcessDNSResult(qtype, dnsres)
	e.logMatched(ctx, host, res.Rules)

	return res
}

// hasReplaceRule reports whether dnsres contains a matching $replace rule.
func hasReplaceRule(dnsres *urlfilter.DNSResult) (ok bool) {
	if dnsres == nil {
		return false
	}

	for _, rule := range dnsres.NetworkRules {
		if rule != nil && rule.IsOptionEnabled(rules.OptionReplace) {
			return true
		}
	}

	return false
}

// domainResult builds a block or allow result for one indexed domain rule.
func domainResult(rule domainindex.Rule, allow bool) (res Result) {
	reason := FilteredBlockList
	if allow {
		reason = NotFilteredAllowList
	}

	return Result{
		Rules: []*ResultRule{{
			Text:         rule.Text,
			FilterListID: rulelist.APIID(rule.ListID),
		}},
		Reason:     reason,
		IsFiltered: reason == FilteredBlockList,
	}
}

// hostsResult builds the hosts-file result for qtype.  Address-specific IPs are
// attached only for the matching address family.  Other query types are still
// blocked, and the first IPv4 rule is reported when there is one.
func hostsResult(qtype uint16, hosts []domainindex.Host) (res Result) {
	v4 := make([]domainindex.Host, 0, len(hosts))
	v6 := make([]domainindex.Host, 0, len(hosts))
	for _, host := range hosts {
		if host.IP.Is4() {
			v4 = append(v4, host)
		} else {
			v6 = append(v6, host)
		}
	}

	switch {
	case qtype == dns.TypeA && len(v4) > 0:
		return hostsRules(v4, true)
	case qtype == dns.TypeAAAA && len(v6) > 0:
		return hostsRules(v6, true)
	case len(v4) > 0:
		return hostsRules(v4[:1], false)
	case len(v6) > 0:
		return hostsRules(v6[:1], false)
	default:
		return Result{}
	}
}

// hostsRules converts hosts into a block result.  withIP attaches each rule's
// address; callers leave it unset for query types that do not use that family.
func hostsRules(hosts []domainindex.Host, withIP bool) (res Result) {
	matched := make([]*ResultRule, len(hosts))
	for i, host := range hosts {
		matched[i] = &ResultRule{
			Text:         host.Text,
			FilterListID: rulelist.APIID(host.ListID),
		}
		if withIP {
			matched[i].IP = host.IP
		}
	}

	return Result{
		Rules:      matched,
		Reason:     FilteredBlockList,
		IsFiltered: true,
	}
}

// logMatched logs each applied rule at debug level.
func (e *compactEngine) logMatched(ctx context.Context, host string, matched []*ResultRule) {
	if !e.flt.logger.Enabled(ctx, slog.LevelDebug) {
		return
	}

	for _, rule := range matched {
		e.flt.logger.DebugContext(
			ctx,
			"found rule for host",
			"host", host,
			"rule", rule.Text,
			"filter_list_id", rule.FilterListID,
		)
	}
}
