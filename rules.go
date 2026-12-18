package audit

import (
	botdetector "github.com/krakend/krakend-botdetector/v3/krakend"
	cb "github.com/krakend/krakend-circuitbreaker/v4/gobreaker"
	cors "github.com/krakend/krakend-cors/v3"
	gelf "github.com/krakend/krakend-gelf/v3"
	gologging "github.com/krakend/krakend-gologging/v3"
	httpcache "github.com/krakend/krakend-httpcache/v3"
	httpsecure "github.com/krakend/krakend-httpsecure/v3"
	jose "github.com/krakend/krakend-jose/v3"
	logstash "github.com/krakend/krakend-logstash/v3"
	ratelimitProxy "github.com/krakend/krakend-ratelimit/v4/proxy"
	ratelimit "github.com/krakend/krakend-ratelimit/v4/router"
	"github.com/luraproject/lura/v3/proxy"
	router "github.com/luraproject/lura/v3/router/gin"
)

func hasBit(x, y int) bool {
	return (x>>y)&1 == 1
}

// forEachBackend calls fn with every backend of the endpoints and async agents
// and of the workflows nested in them, until fn returns false.
func forEachBackend(s *Service, fn func(Backend) bool) {
	for _, e := range s.Endpoints {
		if !walkBackends(e.Backends, fn) {
			return
		}
	}
	for _, a := range s.Agents {
		if !walkBackends(a.Backends, fn) {
			return
		}
	}
}

// walkBackends calls fn with every backend in bs and in their workflows, and
// returns false as soon as fn does.
func walkBackends(bs []Backend, fn func(Backend) bool) bool {
	for _, b := range bs {
		if !fn(b) {
			return false
		}
		if b.Workflow != nil && !walkBackends(b.Workflow.Backends, fn) {
			return false
		}
	}
	return true
}

func hasBasicAuth(s *Service) bool {
	// check basic auth in plugin
	if len(s.Components[PluginHandlerNamespace]) > 0 && hasBit(s.Components[PluginHandlerNamespace][0], parseServerPlugin("basic-auth")) {
		// old plugin basic auth
		return true
	}
	if len(s.Components["auth/basic"]) > 0 && hasBit(s.Components["auth/basic"][0], AuthBasicConfigured) {
		// main server config has auth/basic enabled
		return true
	}

	for _, e := range s.Endpoints {
		if len(e.Components["auth/basic"]) > 0 && hasBit(e.Components["auth/basic"][0], AuthBasicConfigured) {
			return true
		}
	}

	return false
}

func hasTelemetryMissingName(s *Service) bool {
	if hasBit(s.Details[0], ServiceHasName) {
		return false
	}
	if otel, ok := s.Components["telemetry/opentelemetry"]; ok && (len(otel) <= OtelSlotServiceName || otel[OtelSlotServiceName] == 0) {
		return true
	}
	// not hasNoMetrics: it also counts otel, which has its own service_name
	_, ok := s.Components["telemetry/newrelic"]
	return ok
}

func hasDeprecatedServerPlugin(pluginName string) func(s *Service) bool {
	return func(s *Service) bool {
		serverPlugins, ok := s.Components[PluginHandlerNamespace]
		if !ok {
			return false
		}
		if len(serverPlugins) < 1 {
			return false
		}
		if hasBit(serverPlugins[0], parseServerPlugin(pluginName)) {
			return true
		}
		return false
	}
}

func hasApiKeys(s *Service) bool {
	_, ok := s.Components["auth/api-keys"]
	return ok
}

func hasNoJWT(s *Service) bool {
	for _, e := range s.Endpoints {
		if _, ok := e.Components[jose.ValidatorNamespace]; ok {
			return false
		}
	}
	return true
}

func hasInsecureConnections(s *Service) bool {
	return hasBit(s.Details[0], ServiceAllowInsecureConnections)
}

func hasNoTLS(s *Service) bool {
	return !hasBit(s.Details[0], ServiceHasTLS)
}

func hasTLSDisabled(s *Service) bool {
	return hasBit(s.Details[0], ServiceHasTLS) && !hasBit(s.Details[0], ServiceTLSEnabled)
}

func hasNoHTTPSecure(s *Service) bool {
	_, ok := s.Components[httpsecure.Namespace]
	return !ok
}

func hasH2C(s *Service) bool {
	if hasBit(s.Details[0], ServiceUseH2C) {
		return true
	}
	// this is the deprecated way of assing h2c
	v, ok := s.Components[router.Namespace]
	if !ok || len(v) == 0 {
		return false
	}
	return hasBit(v[0], RouterUseH2C)
}

func hasBackendInsecureConnections(s *Service) bool {
	found := false
	forEachBackend(s, func(b Backend) bool {
		v, ok := b.Components["backend/http/client"]
		found = ok && len(v) > 0 && hasBit(v[0], BackendComponentHTTPClientAllowInsecureConnections)
		return !found
	})
	return found
}

func hasEndpointWildcard(s *Service) bool {
	for _, e := range s.Endpoints {
		if hasBit(e.Details[4], BitEndpointWildcard) {
			return true
		}
	}
	return false
}

func hasEndpointCatchAll(s *Service) bool {
	for _, e := range s.Endpoints {
		if hasBit(e.Details[4], BitEndpointCatchAll) {
			return true
		}
	}
	return false
}

func hasMultipleUnsafeMethods(s *Service) bool {
	for _, e := range s.Endpoints {
		if e.Details[5] > 1 {
			return true
		}
	}
	return false
}

func hasSequentialProxy(s *Service) bool {
	for _, e := range s.Endpoints {
		p, ok := e.Components[proxy.Namespace]
		if ok && len(p) > 0 && hasBit(p[0], ProxySequential) {
			return true
		}
	}
	return false
}

func hasQueryStringWildcard(s *Service) bool {
	for _, e := range s.Endpoints {
		if hasBit(e.Details[4], 1) {
			return true
		}
	}
	return false
}

func hasHeadersWildcard(s *Service) bool {
	for _, e := range s.Endpoints {
		if hasBit(e.Details[4], 2) {
			return true
		}
	}
	return false
}

func hasNoObfuscatedVersionHeader(s *Service) bool {
	v, ok := s.Components[router.Namespace]
	if !ok || len(v) == 0 {
		return true
	}
	return !hasBit(v[0], RouterHideVersionHeader)
}

func hasNoCORS(s *Service) bool {
	_, ok := s.Components[cors.Namespace]
	return !ok
}

func hasBotdetectorDisabled(s *Service) bool {
	return !hasServiceOrEndpointComponent(s, botdetector.Namespace)
}

// hasServiceOrEndpointComponent tells if the namespace is set at the service
// level or in any endpoint
func hasServiceOrEndpointComponent(s *Service, namespace string) bool {
	if _, ok := s.Components[namespace]; ok {
		return true
	}
	for _, e := range s.Endpoints {
		if _, ok := e.Components[namespace]; ok {
			return true
		}
	}
	return false
}

func hasNoRatelimit(s *Service) bool {
	if hasAnyComponent(s.Components, ratelimit.Namespace, "qos/ratelimit/service",
		"qos/ratelimit/service/redis", "qos/ratelimit/tiered", "governance/quota") {
		return false
	}
	for _, e := range s.Endpoints {
		if hasAnyComponent(e.Components, ratelimit.Namespace, ratelimitProxy.Namespace,
			"qos/ratelimit/router/redis", "qos/ratelimit/tiered", "governance/quota") {
			return false
		}
	}
	// only the backends behind an endpoint count: an async agent has no
	// clients to limit
	for _, e := range s.Endpoints {
		if !walkBackends(e.Backends, func(b Backend) bool {
			return !hasAnyComponent(b.Components, ratelimitProxy.Namespace, "governance/quota")
		}) {
			return false
		}
	}

	serverPlugins, ok := s.Components[PluginHandlerNamespace]
	if ok && len(serverPlugins) > 0 {
		pluginsBitset := serverPlugins[0]
		redisRateLimitBit := parseServerPlugin("redis-ratelimit")
		if hasBit(pluginsBitset, redisRateLimitBit) {
			return false
		}
	}

	return true
}

// hasAnyComponent tells if any of the namespaces is in the components
func hasAnyComponent(c Component, namespaces ...string) bool {
	for _, ns := range namespaces {
		if _, ok := c[ns]; ok {
			return true
		}
	}
	return false
}

func hasNoCB(s *Service) bool {
	for _, e := range s.Endpoints {
		if _, ok := e.Components[cb.Namespace]; ok {
			return false
		}
	}
	found := false
	forEachBackend(s, func(b Backend) bool {
		found = hasAnyComponent(b.Components, cb.Namespace, "qos/circuit-breaker/http")
		return !found
	})
	return !found
}

func hasTimeoutBiggerThan(d int) func(*Service) bool {
	return func(s *Service) bool {
		for _, e := range s.Endpoints {
			if e.Details[3] > d {
				return true
			}
		}
		return false
	}
}

func hasNoMetrics(s *Service) bool {
	if _, ok := s.Components["telemetry/newrelic"]; ok {
		return false
	}

	otel, ok := s.Components["telemetry/opentelemetry"]
	// OTLP exporters with metrics enabled + prometheus exporters
	return !ok || len(otel) < 5 || otel[2]+otel[4] < 1
}

func hasSeveralTelemetryComponents(s *Service) bool {
	tot := 0
	if _, ok := s.Components["telemetry/newrelic"]; ok {
		tot++
	}

	otel, okOTEL := s.Components["telemetry/opentelemetry"]
	if okOTEL && len(otel) >= 5 {
		// OTL enabled metrics + prometheus
		tot += otel[2] + otel[4]
	}
	return tot > 1
}

func hasNoTracing(s *Service) bool {
	_, ok := s.Components["telemetry/newrelic"]

	otel, okOTEL := s.Components["telemetry/opentelemetry"]
	if okOTEL {
		// in position 3 we have number of enabled OTEL exporters for traces:
		if len(otel) < 4 || otel[3] < 1 {
			okOTEL = false
		}
	}
	return !ok && !okOTEL
}

func hasDeprecatedInstana(s *Service) bool {
	_, ok := s.Components["telemetry/instana"]
	return ok
}

func hasDeprecatedGanalytics(s *Service) bool {
	_, ok := s.Components["telemetry/ganalytics"]
	return ok
}

func hasRemovedMetrics(s *Service) bool {
	_, ok := s.Components["telemetry/metrics"]
	return ok
}

func hasDeprecatedTLSPrivPubKey(s *Service) bool {
	return hasBit(s.Details[0], ServiceTLSPrivPubKey)
}

func hasNoLogging(s *Service) bool {
	_, ok1 := s.Components[gologging.Namespace]
	_, ok2 := s.Components[gelf.Namespace]
	_, ok3 := s.Components[logstash.Namespace]
	return !ok1 && !ok2 && !ok3
}

func hasRestfulDisabled(s *Service) bool {
	return hasBit(s.Details[0], ServiceDisableStrictREST)
}

func hasDebugEnabled(s *Service) bool {
	return hasBit(s.Details[0], ServiceDebug)
}

func hasEchoEnabled(s *Service) bool {
	return hasBit(s.Details[0], ServiceEcho)
}

func hasEndpointWithoutBackends(s *Service) bool {
	for _, e := range s.Endpoints {
		if len(e.Backends) == 0 {
			return true
		}
	}
	return false
}

func hasASingleBackendPerEndpoint(s *Service) bool {
	for _, e := range s.Endpoints {
		if len(e.Backends) > 1 {
			return false
		}
	}
	return true
}

func hasAllEndpointsAsNoop(s *Service) bool {
	for _, e := range s.Endpoints {
		if !hasBit(e.Details[0], EncodingNOOP) {
			return false
		}
	}
	return true
}

func hasSequentialStart(s *Service) bool {
	return hasBit(s.Details[0], ServiceSequentialStart) && len(s.Agents) >= 10
}

func hasEmptyGRPCServer(s *Service) bool {
	return len(s.Components["grpc"]) > 0 && s.Components["grpc"][0] == 0
}

func hasUnlimitedCache(s *Service) bool {
	found := false
	forEachBackend(s, func(b Backend) bool {
		cache, ok := b.Components[httpcache.Namespace]
		// a qos/http-cache that is not an object is stored as an empty slice,
		// and krakend-httpcache falls back to an unbounded cache
		found = ok && (len(cache) == 0 || !hasBit(cache[0], 1) || !hasBit(cache[0], 2))
		return !found
	})
	return found
}
