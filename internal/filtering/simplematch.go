package filtering

import (
	"context"
	"log/slog"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/domainindex"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// matchAllow applies whitelist filters.  A match here is an allow, including
// rules written without "@@", because membership in the allowlist is what
// makes them exceptions.
func (d *DNSFilter) matchAllow(
	ctx context.Context,
	host string,
	req *urlfilter.DNSRequest,
) (res Result, ok bool, err error) {
	if d.filteringEngineAllow != nil {
		dnsres, matched := d.filteringEngineAllow.MatchRequest(req)
		if matched {
			res, err = d.matchHostProcessAllowList(ctx, host, dnsres)

			return res, true, err
		}
	}

	if rule, matched := d.allowIndex.MatchDomain(host, true); matched {
		res = domainResult(rule, true)
		d.logMatched(ctx, host, res.Rules)

		return res, true, nil
	}

	if rule, matched := d.allowIndex.MatchDomain(host, false); matched {
		res = domainResult(rule, true)
		d.logMatched(ctx, host, res.Rules)

		return res, true, nil
	}

	hosts := d.allowIndex.MatchHosts(host)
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
	d.logMatched(ctx, host, res.Rules)

	return res, true, nil
}

// matchBlock applies blocklist rules.  $important rules and $dnsrewrite rules
// are left to urlfilter, which has already been consulted by the caller.
// Plain domain exceptions beat plain domain blocks.  Hosts-file rules apply
// only when no domain rule matched, which is the urlfilter order.
func (d *DNSFilter) matchBlock(
	ctx context.Context,
	host string,
	qtype uint16,
	dnsres *urlfilter.DNSResult,
	matchedEngine bool,
) (res Result) {
	basic := dnsres.NetworkRule
	if basic != nil && basic.IsOptionEnabled(rules.OptionImportant) {
		return d.finishEngineResult(ctx, host, qtype, dnsres)
	}

	// A matching $replace rule suppresses every basic network rule in
	// urlfilter, including rules that now live in the domain index.
	replaced := hasReplaceRule(dnsres)

	if !replaced {
		if rule, ok := d.blockIndex.MatchDomain(host, true); ok {
			res = domainResult(rule, true)
			d.logMatched(ctx, host, res.Rules)

			return res
		}
	}

	// A plain "||domain^" rule has no modifiers.  Any basic rule that stayed on
	// the engine, allow or block, outranks it: $important was handled above,
	// and a whitelist or a modified rule ($dnstype, $client, …) beats a plain
	// domain block.
	if basic != nil {
		return d.finishEngineResult(ctx, host, qtype, dnsres)
	}

	if !replaced {
		if rule, ok := d.blockIndex.MatchDomain(host, false); ok {
			res = domainResult(rule, false)
			d.logMatched(ctx, host, res.Rules)

			return res
		}
	}

	if hosts := d.blockIndex.MatchHosts(host); len(hosts) > 0 {
		res = hostsResult(qtype, hosts)
		d.logMatched(ctx, host, res.Rules)

		return res
	}

	if matchedEngine {
		return d.finishEngineResult(ctx, host, qtype, dnsres)
	}

	return Result{}
}

// finishEngineResult converts a urlfilter result and logs it.
func (d *DNSFilter) finishEngineResult(
	ctx context.Context,
	host string,
	qtype uint16,
	dnsres *urlfilter.DNSResult,
) (res Result) {
	res = d.matchHostProcessDNSResult(qtype, dnsres)
	d.logMatched(ctx, host, res.Rules)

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
func (d *DNSFilter) logMatched(ctx context.Context, host string, matched []*ResultRule) {
	if !d.logger.Enabled(ctx, slog.LevelDebug) {
		return
	}

	for _, rule := range matched {
		d.logger.DebugContext(
			ctx,
			"found rule for host",
			"host", host,
			"rule", rule.Text,
			"filter_list_id", rule.FilterListID,
		)
	}
}
