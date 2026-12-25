package filtering

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
)

// engineEnv is the name of the environment variable that selects the engine for
// the filtering rules.  An empty value means [engineNameCompact].
const engineEnv = "ADGUARD_HOME_FILTERING_ENGINE"

// Valid values of [engineEnv].
const (
	// engineNameCompact is the [compactEngine], which needs little memory.
	engineNameCompact = "compact"

	// engineNameLegacy is the original engine, which keeps all rules in
	// urlfilter.  It is not a [ruleEngine], but the code in filtering.go, which
	// is the same as in the upstream version.
	engineNameLegacy = "legacy"
)

// ruleEngine is a replacement for the original engine.  To add one, implement
// this interface and extend [DNSFilter.setEngineBuilder].
type ruleEngine interface {
	// match applies the rules to req.  If protectionEnabled is false, only the
	// $dnsrewrite rules are applied.  It must be safe for concurrent use, and
	// the result must remain valid after Close.
	match(
		ctx context.Context,
		req *urlfilter.DNSRequest,
		protectionEnabled bool,
	) (res Result, err error)

	// Closer releases the resources of the engine.  It is not called
	// concurrently with match.
	io.Closer
}

// engineBuilder creates an engine from the filters.
type engineBuilder func(
	ctx context.Context,
	allowFilters []Filter,
	blockFilters []Filter,
) (e ruleEngine, err error)

// setEngineBuilder sets d.buildEngine according to the environment.  It leaves
// d.buildEngine nil if the original engine should be used.
func (d *DNSFilter) setEngineBuilder(ctx context.Context) {
	name := os.Getenv(engineEnv)
	switch name {
	case engineNameLegacy:
		// Go on.
	case "", engineNameCompact:
		name = engineNameCompact
	default:
		d.logger.WarnContext(
			ctx,
			"unknown filtering engine; using default",
			"env", engineEnv,
			"value", name,
			"default", engineNameCompact,
		)
		name = engineNameCompact
	}

	d.logger.InfoContext(ctx, "using filtering engine", "name", name)

	if name == engineNameCompact {
		d.buildEngine = d.newCompactEngineBuilder(ctx)
	}
}

// initEngine builds a new engine using d.buildEngine, which must not be nil, and
// replaces the current one.  The current one is used until then.
func (d *DNSFilter) initEngine(ctx context.Context, allowFilters, blockFilters []Filter) (err error) {
	e, err := d.buildEngine(ctx, allowFilters, blockFilters)
	if err != nil {
		return fmt.Errorf("building engine: %w", err)
	}

	func() {
		d.engineLock.Lock()
		defer d.engineLock.Unlock()

		d.reset(ctx)
		d.engine = e
	}()

	// Make sure that the OS reclaims memory as soon as possible.
	debug.FreeOSMemory()

	return nil
}

// closeEngine closes the current engine, if any.  d.engineLock must be locked.
func (d *DNSFilter) closeEngine(ctx context.Context) {
	if d.engine == nil {
		return
	}

	err := d.engine.Close()
	if err != nil {
		d.logger.ErrorContext(ctx, "closing filtering engine", slogutil.KeyError, err)
	}

	d.engine = nil
}
