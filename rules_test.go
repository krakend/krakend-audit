package audit

import (
	"testing"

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
	router "github.com/luraproject/lura/v3/router/gin"
)

func Test_hasBasicAuth(t *testing.T) {
	// bit 2 was the basic-auth plugin, which KrakenD 3.0 removed
	if hasBasicAuth(&Service{Components: Component{PluginHandlerNamespace: []int{1 << 2}}}) {
		t.Error("false positive on the retired basic-auth plugin")
	}

	if hasBasicAuth(&Service{Components: Component{}}) {
		t.Error("false positive")
	}

	if hasBasicAuth(&Service{Components: Component{PluginHandlerNamespace: []int{0}}}) {
		t.Error("false positive")
	}

	if !hasBasicAuth(&Service{Components: Component{"auth/basic": []int{1 << AuthBasicConfigured}}}) {
		t.Error("false negative at service level")
	}

	if !hasBasicAuth(&Service{Endpoints: []Endpoint{{Components: Component{"auth/basic": []int{1 << AuthBasicConfigured}}}}}) {
		t.Error("false negative at endpoint level")
	}

	if hasBasicAuth(&Service{Components: Component{"auth/basic": []int{}}}) {
		t.Error("false positive on an empty component")
	}
}

func Test_hasSequentialProxy(t *testing.T) {
	withProxy := func(v int) *Service {
		return &Service{Endpoints: []Endpoint{{Components: Component{"proxy": []int{v}}}}}
	}

	if !hasSequentialProxy(withProxy(1 << ProxySequential)) {
		t.Error("false negative")
	}

	if hasSequentialProxy(withProxy(1 << ProxyFallback)) {
		t.Error("false positive on a fallback proxy")
	}

	if hasSequentialProxy(&Service{Endpoints: []Endpoint{{}}}) {
		t.Error("false positive")
	}
}

func Test_hasApiKeys(t *testing.T) {
	if !hasApiKeys(&Service{Components: Component{"auth/api-keys": []int{}}}) {
		t.Error("false negative")
	}

	if hasApiKeys(&Service{Components: Component{}}) {
		t.Error("false positive")
	}
}

func Test_hasNoJWT(t *testing.T) {
	if hasNoJWT(&Service{Endpoints: []Endpoint{{Components: Component{jose.ValidatorNamespace: []int{}}}}}) {
		t.Error("false positive")
	}

	if !hasNoJWT(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasInsecureConnections(t *testing.T) {
	if hasInsecureConnections(&Service{Details: []int{2}}) {
		t.Error("false positive")
	}

	if !hasInsecureConnections(&Service{Details: []int{24}}) {
		t.Error("false negative")
	}
}

func Test_hasNoTLS(t *testing.T) {
	if hasNoTLS(&Service{Details: []int{1 << 5}}) {
		t.Error("false positive")
	}

	if !hasNoTLS(&Service{Details: []int{24}}) {
		t.Error("false negative")
	}
}

func Test_hasTLSDisabled(t *testing.T) {
	if hasTLSDisabled(&Service{Details: []int{1 << 6}}) {
		t.Error("false positive")
	}
	if hasTLSDisabled(&Service{Details: []int{1<<5 + 1<<6}}) {
		t.Error("false positive")
	}

	if !hasTLSDisabled(&Service{Details: []int{1 << 5}}) {
		t.Error("false negative")
	}
}

func Test_hasNoHTTPSecure(t *testing.T) {
	if hasNoHTTPSecure(&Service{Components: Component{httpsecure.Namespace: []int{}}}) {
		t.Error("false positive")
	}

	// security/http only works at the service level
	if !hasNoHTTPSecure(&Service{Endpoints: []Endpoint{{}, {Components: Component{httpsecure.Namespace: []int{}}}}}) {
		t.Error("false negative with an endpoint-only config")
	}

	if !hasNoHTTPSecure(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasNoObfuscatedVersionHeader(t *testing.T) {
	if hasNoObfuscatedVersionHeader(&Service{Components: Component{router.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}

	if !hasNoObfuscatedVersionHeader(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasNoCORS(t *testing.T) {
	if hasNoCORS(&Service{Components: Component{cors.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}

	// security/cors only works at the service level
	if !hasNoCORS(&Service{Endpoints: []Endpoint{{}, {Components: Component{cors.Namespace: []int{}}}}}) {
		t.Error("false negative with an endpoint-only config")
	}

	if !hasNoCORS(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasBotdetectorDisabled(t *testing.T) {
	if hasBotdetectorDisabled(&Service{Components: Component{botdetector.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}

	if hasBotdetectorDisabled(&Service{Endpoints: []Endpoint{{}, {Components: Component{botdetector.Namespace: []int{}}}}}) {
		t.Error("false positive at endpoint level")
	}

	if !hasBotdetectorDisabled(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasNoRatelimit(t *testing.T) {
	if hasNoRatelimit(&Service{Components: Component{ratelimit.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}
	if hasNoRatelimit(&Service{Endpoints: []Endpoint{{Components: Component{ratelimit.Namespace: []int{1 << 17}}}}}) {
		t.Error("false positive")
	}
	if hasNoRatelimit(&Service{Endpoints: []Endpoint{{Components: Component{ratelimitProxy.Namespace: []int{1 << 17}}}}}) {
		t.Error("false positive")
	}
	if hasNoRatelimit(&Service{Endpoints: []Endpoint{{Backends: []Backend{{Components: Component{ratelimitProxy.Namespace: []int{1 << 17}}}}}}}) {
		t.Error("false positive")
	}

	for _, ns := range []string{"qos/ratelimit/service", "qos/ratelimit/service/redis", "qos/ratelimit/tiered", "governance/quota"} {
		if hasNoRatelimit(&Service{Components: Component{ns: []int{}}}) {
			t.Errorf("false positive with %s at service level", ns)
		}
	}
	for _, ns := range []string{"qos/ratelimit/router/redis", "qos/ratelimit/tiered", "governance/quota"} {
		if hasNoRatelimit(&Service{Endpoints: []Endpoint{{Components: Component{ns: []int{}}}}}) {
			t.Errorf("false positive with %s at endpoint level", ns)
		}
	}
	if hasNoRatelimit(&Service{Endpoints: []Endpoint{{Backends: []Backend{{Components: Component{"governance/quota": []int{}}}}}}}) {
		t.Error("false positive with governance/quota at backend level")
	}

	if !hasNoRatelimit(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
	// bit 4 was the redis-ratelimit plugin, which KrakenD 3.0 removed
	if !hasNoRatelimit(&Service{Components: Component{PluginHandlerNamespace: []int{1 << 4, 1, 0, 0}}}) {
		t.Error("false negative with the retired redis-ratelimit plugin")
	}
}

func Test_hasDeprecatedServerPlugin(t *testing.T) {
	hasWildcard := hasDeprecatedServerPlugin("wildcard")

	if !hasWildcard(&Service{Components: Component{PluginHandlerNamespace: []int{1 << PluginServerWildcard, 1, 0, 0}}}) {
		t.Error("false negative")
	}
	// payloads from v2 gateways only have slot 0
	if !hasWildcard(&Service{Components: Component{PluginHandlerNamespace: []int{1 << PluginServerWildcard}}}) {
		t.Error("false negative on a v2 payload")
	}
	if hasWildcard(&Service{Components: Component{PluginHandlerNamespace: []int{1 << PluginServerGeoIP, 1, 0, 0}}}) {
		t.Error("false positive with another built-in")
	}
	if hasWildcard(&Service{Components: Component{PluginHandlerNamespace: []int{}}}) {
		t.Error("false positive on an empty component")
	}
	if hasWildcard(&Service{Components: Component{}}) {
		t.Error("false positive without plugins")
	}
	if hasDeprecatedServerPlugin("unknown")(&Service{Components: Component{PluginHandlerNamespace: []int{1 << PluginCustom, 1, 1, 0}}}) {
		t.Error("false positive on a name that is not a built-in")
	}
}

func Test_hasNoCB(t *testing.T) {
	if hasNoCB(&Service{Endpoints: []Endpoint{{Components: Component{cb.Namespace: []int{1 << 17}}}}}) {
		t.Error("false positive")
	}
	if hasNoCB(&Service{Endpoints: []Endpoint{{Backends: []Backend{{Components: Component{cb.Namespace: []int{1 << 17}}}}}}}) {
		t.Error("false positive")
	}

	if !hasNoCB(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasNoHttpCB(t *testing.T) {
	if hasNoCB(&Service{Endpoints: []Endpoint{{Backends: []Backend{{Components: Component{"qos/circuit-breaker/http": []int{1 << 17}}}}}}}) {
		t.Error("false positive")
	}

	if !hasNoCB(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasTimeoutBiggerThan(t *testing.T) {
	if hasTimeoutBiggerThan(1000)(&Service{Endpoints: []Endpoint{{Details: []int{0, 0, 0, 100}}}}) {
		t.Error("false positive")
	}

	if !hasTimeoutBiggerThan(1000)(&Service{Endpoints: []Endpoint{{Details: []int{0, 0, 0, 10000}}}}) {
		t.Error("false negative")
	}
}

func Test_hasNoMetrics(t *testing.T) {
	if hasNoMetrics(&Service{Components: Component{"telemetry/newrelic": []int{1 << 17}}}) {
		t.Error("false positive")
	}
	// opentelemetry slots: period, sample rate, OTLP metrics, OTLP traces, prometheus
	if hasNoMetrics(&Service{Components: Component{"telemetry/opentelemetry": []int{30, 25, 1, 0, 0}}}) {
		t.Error("false positive with OTLP metrics")
	}
	if hasNoMetrics(&Service{Components: Component{"telemetry/opentelemetry": []int{30, 25, 0, 1, 1}}}) {
		t.Error("false positive with prometheus")
	}

	if !hasNoMetrics(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
	if !hasNoMetrics(&Service{Components: Component{"telemetry/opentelemetry": []int{30, 25, 0, 1, 0}}}) {
		t.Error("false negative with opentelemetry exporting only traces")
	}
	if !hasNoMetrics(&Service{Components: Component{"telemetry/opentelemetry": []int{}}}) {
		t.Error("false negative with an empty opentelemetry component")
	}
	// removed in v3: the gateway ignores them
	for _, ns := range []string{"telemetry/metrics", "telemetry/ganalytics", "telemetry/instana"} {
		if !hasNoMetrics(&Service{Components: Component{ns: []int{1 << 17}}}) {
			t.Errorf("false negative with the removed %s", ns)
		}
	}
}

func Test_hasRemovedMetrics(t *testing.T) {
	if !hasRemovedMetrics(&Service{Components: Component{"telemetry/metrics": []int{}}}) {
		t.Error("false negative")
	}
	if hasRemovedMetrics(&Service{Components: Component{"telemetry/opentelemetry": []int{30, 25, 1, 0, 1}}}) {
		t.Error("false positive")
	}
}

func Test_hasTelemetryMissingName(t *testing.T) {
	named := addBit(0, ServiceHasName)
	otelNamed := []int{30, 25, 0, 1, 1, 1}
	otelUnnamed := []int{30, 25, 0, 1, 1, 0}
	otelOld := []int{30, 25, 0, 1, 1}
	for _, tc := range []struct {
		name string
		s    Service
		want bool
	}{
		{"no telemetry", Service{Details: []int{0}, Components: Component{}}, false},
		{"otel without names", Service{Details: []int{0}, Components: Component{"telemetry/opentelemetry": otelUnnamed}}, true},
		{"otel without service_name slot", Service{Details: []int{0}, Components: Component{"telemetry/opentelemetry": otelOld}}, true},
		{"otel with service_name", Service{Details: []int{0}, Components: Component{"telemetry/opentelemetry": otelNamed}}, false},
		{"otel with root name", Service{Details: []int{named}, Components: Component{"telemetry/opentelemetry": otelUnnamed}}, false},
		{"newrelic without name", Service{Details: []int{0}, Components: Component{"telemetry/newrelic": []int{}}}, true},
		{"newrelic with root name", Service{Details: []int{named}, Components: Component{"telemetry/newrelic": []int{}}}, false},
		{"removed metrics without name", Service{Details: []int{0}, Components: Component{"telemetry/metrics": []int{}}}, false},
		{"removed ganalytics without name", Service{Details: []int{0}, Components: Component{"telemetry/ganalytics": []int{}}}, false},
		{"removed instana without name", Service{Details: []int{0}, Components: Component{"telemetry/instana": []int{}}}, false},
		{"otel with service_name and newrelic", Service{Details: []int{0}, Components: Component{"telemetry/opentelemetry": otelNamed, "telemetry/newrelic": []int{}}}, true},
		{"otel with service_name, newrelic and root name", Service{Details: []int{named}, Components: Component{"telemetry/opentelemetry": otelNamed, "telemetry/newrelic": []int{}}}, false},
	} {
		if got := hasTelemetryMissingName(&tc.s); got != tc.want {
			t.Errorf("%s: have %v, want %v", tc.name, got, tc.want)
		}
	}
}

func Test_hasSeveralTelemetryComponents(t *testing.T) {
	otelMetrics := []int{30, 25, 1, 0, 0}
	for _, tc := range []struct {
		name string
		c    Component
		want bool
	}{
		{"no telemetry", Component{}, false},
		{"newrelic", Component{"telemetry/newrelic": []int{1 << 17}}, false},
		{"otel metrics", Component{"telemetry/opentelemetry": otelMetrics}, false},
		{"newrelic and otel metrics", Component{"telemetry/newrelic": []int{1 << 17}, "telemetry/opentelemetry": otelMetrics}, true},
		// removed in v3: the gateway ignores them
		{"removed metrics and otel metrics", Component{"telemetry/metrics": []int{1 << 17}, "telemetry/opentelemetry": otelMetrics}, false},
		{"removed ganalytics and otel metrics", Component{"telemetry/ganalytics": []int{1 << 17}, "telemetry/opentelemetry": otelMetrics}, false},
		{"removed instana and otel metrics", Component{"telemetry/instana": []int{1 << 17}, "telemetry/opentelemetry": otelMetrics}, false},
	} {
		if got := hasSeveralTelemetryComponents(&Service{Components: tc.c}); got != tc.want {
			t.Errorf("%s: have %v, want %v", tc.name, got, tc.want)
		}
	}
}

func Test_hasNoTracing(t *testing.T) {
	if hasNoTracing(&Service{Components: Component{"telemetry/newrelic": []int{1 << 17}}}) {
		t.Error("false positive")
	}
	// removed in v3: the gateway ignores it
	if !hasNoTracing(&Service{Components: Component{"telemetry/instana": []int{1 << 17}}}) {
		t.Error("false negative with the removed telemetry/instana")
	}

	if !hasNoTracing(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasNoLogging(t *testing.T) {
	if hasNoLogging(&Service{Components: Component{gologging.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}
	if hasNoLogging(&Service{Components: Component{gelf.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}
	if hasNoLogging(&Service{Components: Component{logstash.Namespace: []int{1 << 17}}}) {
		t.Error("false positive")
	}

	if !hasNoLogging(&Service{Components: Component{}}) {
		t.Error("false negative")
	}
}

func Test_hasRestfulDisabled(t *testing.T) {
	if hasRestfulDisabled(&Service{Details: []int{0}}) {
		t.Error("false positive")
	}

	if !hasRestfulDisabled(&Service{Details: []int{1 << ServiceDisableStrictREST}}) {
		t.Error("false negative")
	}
}

func Test_hasDebugEnabled(t *testing.T) {
	if hasDebugEnabled(&Service{Details: []int{0}}) {
		t.Error("false positive")
	}

	if !hasDebugEnabled(&Service{Details: []int{1 << ServiceDebug}}) {
		t.Error("false negative")
	}
}

func Test_hasEndpointWithoutBackends(t *testing.T) {
	if hasEndpointWithoutBackends(&Service{Endpoints: []Endpoint{{Backends: []Backend{{}}}}}) {
		t.Error("false positive")
	}

	if !hasEndpointWithoutBackends(&Service{Endpoints: []Endpoint{{}}}) {
		t.Error("false negative")
	}
}

func Test_hasASingleBackendPerEndpoint(t *testing.T) {
	if hasASingleBackendPerEndpoint(&Service{Endpoints: []Endpoint{{Backends: []Backend{{}, {}}}}}) {
		t.Error("false positive")
	}

	if !hasASingleBackendPerEndpoint(&Service{Endpoints: []Endpoint{{Backends: []Backend{{}}}}}) {
		t.Error("false negative")
	}
}

func Test_hasAllEndpointsAsNoop(t *testing.T) {
	if hasAllEndpointsAsNoop(&Service{Endpoints: []Endpoint{{Details: []int{2}}}}) {
		t.Error("false positive")
	}

	if !hasAllEndpointsAsNoop(&Service{Endpoints: []Endpoint{{Details: []int{1}}}}) {
		t.Error("false negative")
	}
}

func Test_hasUnlimitedCache(t *testing.T) {
	withCache := func(v []int) *Service {
		return &Service{Endpoints: []Endpoint{{Backends: []Backend{{Components: Component{httpcache.Namespace: v}}}}}}
	}

	if !hasUnlimitedCache(withCache([]int{1})) {
		t.Error("false negative")
	}

	if hasUnlimitedCache(withCache([]int{6})) {
		t.Error("false positive")
	}

	// a qos/http-cache that is not an object is parsed as an empty slice, and
	// krakend-httpcache runs an unbounded cache for it
	if !hasUnlimitedCache(withCache([]int{})) {
		t.Error("false negative on an empty component")
	}
}

// Test_backendRules checks that the rules inspecting backends find a backend
// wherever forEachBackend walks: in an endpoint, in an async agent, in a
// workflow, in a nested workflow and in a workflow of an agent, followed by a
// backend without components. The rate limit rule skips the agents: they have
// no clients.
func Test_backendRules(t *testing.T) {
	workflow := func(b Backend) *Endpoint {
		return &Endpoint{Details: []int{1, 1}, Backends: []Backend{b}, Components: Component{}}
	}
	places := func(b Backend) map[string]*Service {
		return map[string]*Service{
			"endpoint":          {Endpoints: []Endpoint{{Backends: []Backend{b, {}}}}},
			"agent":             {Agents: []Agent{{Backends: []Backend{b, {}}}}},
			"workflow":          {Endpoints: []Endpoint{{Backends: []Backend{{Workflow: workflow(b)}, {}}}}},
			"nested workflow":   {Endpoints: []Endpoint{{Backends: []Backend{{}, {Workflow: workflow(Backend{Workflow: workflow(b)})}, {}}}}},
			"workflow of agent": {Agents: []Agent{{Backends: []Backend{{}, {Workflow: workflow(b)}, {}}}}},
		}
	}

	for _, tc := range []struct {
		name         string
		rule         func(*Service) bool
		component    Component
		ignoresAgent bool
	}{
		{"hasBackendInsecureConnections", hasBackendInsecureConnections, Component{"backend/http/client": []int{1<<BackendComponentHTTPClient | 1<<BackendComponentHTTPClientAllowInsecureConnections}}, false},
		{"hasUnlimitedCache", hasUnlimitedCache, Component{httpcache.Namespace: []int{1}}, false},
		{"hasNoCB", hasNoCB, Component{cb.Namespace: []int{}}, false},
		{"hasNoCB http", hasNoCB, Component{"qos/circuit-breaker/http": []int{}}, false},
		{"hasNoRatelimit", hasNoRatelimit, Component{ratelimitProxy.Namespace: []int{}}, true},
		{"hasNoRatelimit quota", hasNoRatelimit, Component{"governance/quota": []int{}}, true},
	} {
		// the rule result for a service without the component
		without := tc.rule(&Service{Components: Component{}})
		for place, s := range places(Backend{Components: tc.component}) {
			want := !without
			if tc.ignoresAgent && len(s.Agents) > 0 {
				want = without
			}
			t.Run(tc.name+"/"+place, func(t *testing.T) {
				if got := tc.rule(s); got != want {
					t.Errorf("got %v, want %v", got, want)
				}
			})
		}
	}
}
