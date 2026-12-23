package audit

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"

	bf "github.com/krakend/bloomfilter/v3/krakend"
	botdetector "github.com/krakend/krakend-botdetector/v3/krakend"
	httpcache "github.com/krakend/krakend-httpcache/v3"
	jose "github.com/krakend/krakend-jose/v3"
	luaproxy "github.com/krakend/krakend-lua/v3/proxy"
	luarouter "github.com/krakend/krakend-lua/v3/router"
	ratelimit "github.com/krakend/krakend-ratelimit/v4/router"
	rss "github.com/krakend/krakend-rss/v3"
	xml "github.com/krakend/krakend-xml/v3"
	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/encoding"
	"github.com/luraproject/lura/v3/proxy"
	router "github.com/luraproject/lura/v3/router/gin"
)

// Parse creates a Service capturing the details of the received configuration
func Parse(cfg *config.ServiceConfig) Service { // skipcq: GO-R1005
	v1 := 0

	if _, ok := cfg.ExtraConfig[PluginServiceNamespace]; ok {
		v1 = addBit(v1, ServicePlugin)
	}

	if cfg.SequentialStart {
		v1 = addBit(v1, ServiceSequentialStart)
	}

	if cfg.Debug {
		v1 = addBit(v1, ServiceDebug)
	}

	if cfg.AllowInsecureConnections || (cfg.ClientTLS != nil && cfg.ClientTLS.AllowInsecureConnections) {
		// this global config is deprecates, see below the allow insecure
		// connections inside the client_tls config:
		v1 = addBit(v1, ServiceAllowInsecureConnections)
	}

	if cfg.DisableStrictREST {
		v1 = addBit(v1, ServiceDisableStrictREST)
	}

	numTLSKeys := 0
	tlsMinVersion := 0
	if cfg.TLS != nil {
		numTLSKeys = len(cfg.TLS.Keys)
		tlsMinVersion = enumIndex(cfg.TLS.MinVersion, TLSVersions)
		v1 = addBit(v1, ServiceHasTLS)
		if !cfg.TLS.IsDisabled {
			v1 = addBit(v1, ServiceTLSEnabled)
		}
		if cfg.TLS.EnableMTLS {
			v1 = addBit(v1, ServiceTLSEnableMTLS)
		}
		if cfg.TLS.DisableSystemCaPool {
			v1 = addBit(v1, ServiceTLSDisableSystemCaPool)
		}
		if len(cfg.TLS.CaCerts) > 0 {
			v1 = addBit(v1, ServiceTLSCaCerts)
		}
		if cfg.TLS.PublicKey != "" || cfg.TLS.PrivateKey != "" {
			v1 = addBit(v1, ServiceTLSPrivPubKey)
		}
	}

	if cfg.Echo {
		v1 = addBit(v1, ServiceEcho)
	}

	if cfg.UseH2C {
		v1 = addBit(v1, ServiceUseH2C)
	}

	if cfg.Name != "" {
		v1 = addBit(v1, ServiceHasName)
	}

	d := make([]int, 5)
	d[0] = v1
	d[ServiceSlotTLSKeys] = numTLSKeys
	d[ServiceSlotTLSMinVersion] = tlsMinVersion
	if cfg.ClientTLS != nil {
		d[ServiceSlotClientTLS], d[ServiceSlotClientTLSMinVersion] = clientTLSBits(cfg.ClientTLS)
	}

	components := parseComponents(cfg.ExtraConfig)
	if _, ok := components[jose.ValidatorNamespace]; ok {
		// the service auth/validator only holds shared_cache_duration, which
		// is sensitive
		components[jose.ValidatorNamespace] = []int{}
	}

	return Service{
		Details:    d,
		Agents:     parseAsyncAgents(cfg.AsyncAgents),
		Endpoints:  parseEndpoints(cfg.Endpoints),
		Components: components,
	}
}

func parseAsyncAgents(as []*config.AsyncAgent) []Agent {
	var agents []Agent

	for _, a := range as {
		agent := Agent{
			Details: []int{
				parseEncoding(a.Encoding),
				a.Consumer.Workers,
				a.Connection.MaxRetries,
				int(a.Consumer.Timeout / time.Millisecond),
			},
			Backends:   parseBackends(a.Backend, 0),
			Components: parseComponents(a.ExtraConfig),
		}

		agents = append(agents, agent)
	}
	return agents
}

const (
	BitEndpointWildcard             int = 0
	BitEndpointQueryStringWildcard  int = 1
	BitEndpointHeaderStringWildcard int = 2
	BitEndpointCatchAll             int = 3
)

func parseEndpoints(es []*config.EndpointConfig) []Endpoint {
	var endpoints []Endpoint

	for _, e := range es {
		wildcards := 0
		if strings.HasSuffix(e.Endpoint, "*") {
			wildcards = 1
		}

		if e.Endpoint == "/__catchall" {
			wildcards = wildcards | (1 << BitEndpointCatchAll)
		}

		for _, s := range e.QueryString {
			if s == "*" {
				wildcards = wildcards | 2
				break
			}
		}
		for _, s := range e.HeadersToPass {
			if s == "*" {
				wildcards = wildcards | 4
				break
			}
		}

		numUnsafeMethods := 0
		for _, b := range e.Backend {
			if b.Method != "HEAD" && b.Method != "GET" {
				numUnsafeMethods++
			} else {
				// TODO: check if this is correct:
				// we consider a gRPC call an unsafe method
				if _, ok := b.ExtraConfig["backend/grpc"]; ok {
					numUnsafeMethods++
				}
			}
		}

		flags, nonAIBackends := endpointFlags(e)
		endpoint := Endpoint{
			Details: []int{
				parseEncoding(e.OutputEncoding),
				len(e.QueryString),
				len(e.HeadersToPass),
				int(e.Timeout / time.Millisecond),
				wildcards,
				numUnsafeMethods,
				flags,         // EndpointSlotFlags
				nonAIBackends, // EndpointSlotNonAIBackends
			},
			Backends:   parseBackends(e.Backend, 0),
			Components: parseComponents(e.ExtraConfig),
		}

		endpoints = append(endpoints, endpoint)
	}
	return endpoints
}

// endpointFlags classifies a root endpoint as AI or normal and returns its
// EndpointFlag* bits and its EndpointSlotNonAIBackends count. An endpoint is
// AI when its extra_config, the extra_config of any of its backends, or the
// extra_config of any backend of a workflow nested at any depth under them has
// a namespace starting with "ai/". The prefix, not a list of namespaces, makes
// new AI components count without a change here.
//
// This is the rule the gateway applies when an AI-only license checks the
// endpoints at startup: change both together, or the telemetry and the
// gateway logs will disagree.
func endpointFlags(e *config.EndpointConfig) (flags, nonAIBackends int) {
	s := endpointScan{}
	if hasAINamespace(e.ExtraConfig) {
		s.flags = addBit(s.flags, EndpointFlagAIOnEndpoint)
	}
	if luaCallsHTTP(e.ExtraConfig, luarouter.Namespace, luaproxy.ProxyNamespace) {
		s.flags = addBit(s.flags, EndpointFlagLuaHTTPResponse)
	}
	for _, b := range e.Backend {
		s.backend(b.ExtraConfig, EndpointFlagAIOnBackend)
	}

	onEndpoint := addBit(0, EndpointFlagAIOnEndpoint)
	onBackends := addBit(addBit(0, EndpointFlagAIOnBackend), EndpointFlagAIInWorkflow)
	if s.flags&(onEndpoint|onBackends) == 0 {
		return s.flags, s.nonAIBackends
	}
	s.flags = addBit(s.flags, EndpointFlagAI)
	if _, mcp := e.ExtraConfig["ai/mcp"]; !mcp && !s.llmOrRouter {
		s.flags = addBit(s.flags, EndpointFlagAICheapOnly)
	}
	if s.conditional && s.flags&onBackends != 0 && s.nonAIBackends > 0 {
		s.flags = addBit(s.flags, EndpointFlagConditionalMixed)
	}
	return s.flags, s.nonAIBackends
}

func hasAINamespace(extra map[string]interface{}) bool {
	for k := range extra {
		if strings.HasPrefix(k, "ai/") {
			return true
		}
	}
	return false
}

// endpointScan collects what endpointFlags finds in the backends of a root
// endpoint and of the workflows nested under them.
type endpointScan struct {
	flags         int
	nonAIBackends int
	llmOrRouter   bool // ai/llm or ai/router in a backend
	conditional   bool // backend/conditional in a backend
}

// backend records the extra_config of a backend, setting aiBit when it has an
// ai/* namespace, and walks the backends of its workflow. Lura doesn't parse
// workflows, so it walks the raw maps and skips any value that doesn't have
// the expected type. The ai/* namespaces in the extra_config of the workflow
// itself are not checked, like in the gateway rule.
func (s *endpointScan) backend(extra map[string]interface{}, aiBit int) {
	ai := hasAINamespace(extra)
	if ai {
		s.flags = addBit(s.flags, aiBit)
	}
	_, llm := extra["ai/llm"]
	_, aiRouter := extra["ai/router"]
	s.llmOrRouter = s.llmOrRouter || llm || aiRouter
	if _, ok := extra["backend/conditional"]; ok {
		s.conditional = true
	}
	if _, ok := extra[PluginClientNamespace]; ok {
		s.flags = addBit(s.flags, EndpointFlagHTTPClientPlugin)
	}
	if luaCallsHTTP(extra, luaproxy.BackendNamespace) {
		s.flags = addBit(s.flags, EndpointFlagLuaHTTPResponse)
	}

	workflow, ok := extra["workflow"].(map[string]interface{})
	if !ok {
		if !ai {
			s.nonAIBackends++
		}
		return
	}
	// The backend holding the workflow makes no call of its own: its
	// url_pattern only declares the variables of the workflow, whose backends
	// are the ones called.
	workflowExtra, _ := workflow["extra_config"].(map[string]interface{})
	if luaCallsHTTP(workflowExtra, luaproxy.ProxyNamespace) {
		s.flags = addBit(s.flags, EndpointFlagLuaHTTPResponse)
	}
	backends, _ := workflow["backend"].([]interface{})
	for _, b := range backends {
		backend, ok := b.(map[string]interface{})
		if !ok {
			continue
		}
		// a backend without an extra_config object is still a backend
		backendExtra, _ := backend["extra_config"].(map[string]interface{})
		s.backend(backendExtra, EndpointFlagAIInWorkflow)
	}
}

// luaCallsHTTP reports whether the pre or post script of a Lua component of
// extra, under any of the namespaces received, contains http_response, the
// Lua helper that calls any URL. This is a fixed substring test and the script
// is never captured. The files listed in sources are not read, so a call made
// from them is not seen.
func luaCallsHTTP(extra map[string]interface{}, namespaces ...string) bool {
	for _, ns := range namespaces {
		cfg, ok := extra[ns].(map[string]interface{})
		if !ok {
			continue
		}
		for _, k := range []string{"pre", "post"} {
			if script, ok := cfg[k].(string); ok && strings.Contains(script, "http_response") {
				return true
			}
		}
	}
	return false
}

func parseEncoding(enc string) int {
	switch enc {
	case encoding.NOOP:
		return addBit(0, EncodingNOOP)
	case encoding.JSON:
		return addBit(0, EncodingJSON)
	case encoding.SAFE_JSON:
		return addBit(0, EncodingSAFEJSON)
	case encoding.STRING:
		return addBit(0, EncodingSTRING)
	case rss.Name:
		return addBit(0, EncodingRSS)
	case xml.Name:
		return addBit(0, EncodingXML)
	default:
		return addBit(0, EncodingOther)
	}
}

// parseBackends returns the backends of an endpoint or agent, with depth 0,
// or of a workflow at that depth, and parses the workflows they declare.
func parseBackends(bs []*config.Backend, depth int) []Backend {
	var backends []Backend

	for _, b := range bs {
		v1 := parseEncoding(b.Encoding)
		if len(b.AllowList) > 0 {
			v1 = addBit(v1, BackendAllow)
		}
		if len(b.DenyList) > 0 {
			v1 = addBit(v1, BackendDeny)
		}
		if len(b.Mapping) > 0 {
			v1 = addBit(v1, BackendMapping)
		}
		if b.Group != "" {
			v1 = addBit(v1, BackendGroup)
		}
		if b.Target != "" {
			v1 = addBit(v1, BackendTarget)
		}
		if b.IsCollection {
			v1 = addBit(v1, BackendIsCollection)
		}
		backend := Backend{
			Details:    []int{v1},
			Components: parseComponents(b.ExtraConfig),
		}
		if w, ok := b.ExtraConfig["workflow"].(map[string]interface{}); ok {
			backend.Workflow = parseWorkflow(w, depth+1)
		}

		backends = append(backends, backend)
	}
	return backends
}

// parseWorkflow returns a workflow, the one of a backend or of an MCP tool, at
// the given nesting depth, or nil when a backend of the workflow can't be
// decoded: the gateway would not run it as written, so it is not audited.
// Lura leaves it in extra_config, so its backends are decoded from the raw
// config.
func parseWorkflow(cfg map[string]interface{}, depth int) *Endpoint {
	raw, _ := cfg["backend"].([]interface{})
	bs := make([]*config.Backend, 0, len(raw))
	for _, r := range raw {
		m, ok := r.(map[string]interface{})
		if !ok {
			return nil
		}
		b := &config.Backend{}
		if err := mapstructure.Decode(m, b); err != nil {
			return nil
		}
		bs = append(bs, b)
	}

	extra, _ := cfg["extra_config"].(map[string]interface{})
	d := make([]int, 2)
	d[WorkflowSlotBackends] = len(bs)
	d[WorkflowSlotDepth] = depth

	return &Endpoint{
		Details:    d,
		Backends:   parseBackends(bs, depth),
		Components: parseComponents(extra),
	}
}

func parseComponents(cfg config.ExtraConfig) Component { // skipcq: GO-R1005
	components := Component{}
	for c, v := range cfg {
		switch c {
		case PluginServiceNamespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			// folder and pattern are left out: folder is sensitive
			res := make([]int, 1)
			res[PluginServiceSlotOnLoadDefaultError] = pluginOnLoadError(cfg["on_load_default_error"])
			components[c] = res

		case PluginHandlerNamespace:
			components[c] = parsePluginList(v, serverPlugins)

		case PluginModifierNamespace:
			components[c] = parsePluginList(v, modifierPlugins)

		case PluginMiddlewareNamespace:
			components[c] = parsePluginList(v, nil)

		case PluginClientNamespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			name, ok := cfg["name"].(string)
			if !ok {
				continue
			}
			res := make([]int, 3)
			res[PluginClientSlotOnLoadError] = pluginOnLoadError(cfg["on_load_error"])
			res[PluginClientSlotNames] = addBit(0, clientPlugins[name])
			components[c] = res

		case proxy.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			components[c] = []int{parseProxy(cfg)}

		case "auth/basic":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			// the users are only counted: their passwords are sensitive
			res := make([]int, 2)
			res[0] = addBit(0, AuthBasicConfigured)
			if nonEmpty(cfg["htpasswd_path"]) {
				res[0] = addBit(res[0], AuthBasicHtpasswdPath)
			}
			res[AuthBasicSlotUsers] = count(cfg["users"])
			components[c] = res

		case "auth/api-keys":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			components[c] = parseAPIKeys(cfg)

		case jose.ValidatorNamespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			components[c] = parseValidator(cfg)

		case jose.SignerNamespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			// kid and keys_to_sign are sensitive: the keys are only counted
			res := make([]int, 3)
			res[0], res[AuthJoseSlotAlg] = parseJose(cfg)
			if b, _ := cfg["full"].(bool); b {
				res[0] = addBit(res[0], AuthSignerFull)
			}
			res[AuthSignerSlotKeysToSign] = count(cfg["keys_to_sign"])
			components[c] = res

		case "auth/gcp":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			f := 0
			if nonEmpty(cfg["credentials_file"]) {
				f = addBit(f, AuthGCPCredentialsFile)
			}
			if nonEmpty(cfg["credentials_json"]) {
				f = addBit(f, AuthGCPCredentialsJSON)
			}
			if nonEmpty(cfg["custom_claims"]) {
				f = addBit(f, AuthGCPCustomClaims)
			}
			components[c] = []int{f}

		case "auth/aws-sigv4":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			f := 0
			if nonEmpty(cfg["assume_role_arn"]) {
				f = addBit(f, AuthAWSSigV4AssumeRoleARN)
			}
			if b, _ := cfg["debug"].(bool); b {
				f = addBit(f, AuthAWSSigV4Debug)
			}
			components[c] = []int{f}

		case "auth/client-credentials":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			f := 0
			if nonEmpty(cfg["endpoint_params"]) {
				f = addBit(f, AuthClientCredentialsEndpointParams)
			}
			components[c] = []int{f}

		case router.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			components[c] = []int{parseRouter(cfg)}

		case bf.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			res := make([]int, 3)
			if hn, ok := cfg["hash_name"].(string); ok && hn == "optimal" {
				res[0] = 1
			}
			if ks, ok := cfg["token_keys"].([]interface{}); ok {
				res[1] = len(ks)
			}
			if s, ok := cfg["revoke_server_ping_url"].(string); ok && s != "" {
				res[2] = 1
			}
			components[c] = res

		case botdetector.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			res := make([]int, 5)
			if ks, ok := cfg["allow"].([]interface{}); ok {
				res[0] = len(ks)
			}
			if ks, ok := cfg["deny"].([]interface{}); ok {
				res[1] = len(ks)
			}
			if ks, ok := cfg["patterns"].([]interface{}); ok {
				res[2] = len(ks)
			}
			if s, ok := cfg["cache_size"].(float64); ok {
				res[3] = int(s)
			}
			if b, ok := cfg["empty_user_agent_is_bot"].(bool); ok && b {
				res[BotDetectorSlotEmptyUserAgentIsBot] = 1
			}
			components[c] = res

		case ratelimit.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				continue
			}

			v1 := 0
			if vs, ok := cfg["max_rate"].(float64); ok && vs > 0 {
				v1 = 1
			}
			if vs, ok := cfg["client_max_rate"].(float64); ok && vs > 0 {
				v1 += 2
			}
			if vs, ok := cfg["strategy"].(string); ok {
				switch vs {
				case "ip":
					v1 += 4
				case "header":
					v1 += 8
				case "param":
					v1 = addBit(v1, RatelimitRouterStrategyParam)
				}
			}

			components[c] = []int{v1}
		case "backend/http/client":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			components[c] = parseHTTPClient(cfg)
		case "telemetry/moesif":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			eventQueueSize, _ := cfg["event_queue_size"].(float64)
			batchSize, _ := cfg["batch_size"].(float64)
			timerWakeupSecs, _ := cfg["timer_wake_up_seconds"].(float64)
			components[c] = []int{int(eventQueueSize), int(batchSize), int(timerWakeupSecs)}
		case "telemetry/opentelemetry":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			metricReportingPeriodFloat, periodOk := cfg["metric_reporting_period"].(float64)
			metricReportingPeriod := int(metricReportingPeriodFloat)
			if !periodOk {
				metricReportingPeriod = -1
			}
			traceSampleRateFloat, rateOk := cfg["trace_sample_rate"].(float64)
			traceSampleRatePercent := int(traceSampleRateFloat * 100.0)
			if !rateOk {
				traceSampleRatePercent = -1
			}
			numOTLPMetrics := 0
			numOTLPTraces := 0
			numPrometheus := 0
			if exporters, ok := cfg["exporters"].(map[string]interface{}); ok {
				if prom, ok := exporters["prometheus"].([]interface{}); ok {
					for _, p := range prom {
						if po, ok := p.(map[string]interface{}); ok {
							if b, ok := po["disable_metrics"].(bool); !ok || !b {
								numPrometheus += 1
							}
						}
					}
				}
				if otlp, ok := exporters["otlp"].([]interface{}); ok {
					for _, o := range otlp {
						if oo, ok := o.(map[string]interface{}); ok {
							if b, ok := oo["disable_metrics"].(bool); !ok || !b {
								numOTLPMetrics += 1
							}
							if b, ok := oo["disable_traces"].(bool); !ok || !b {
								numOTLPTraces += 1
							}
						}
					}
				}
			}
			serviceName := 0
			if n, ok := cfg["service_name"].(string); ok && n != "" {
				serviceName = 1
			}
			components[c] = []int{
				metricReportingPeriod,  // warn about too low values in prod
				traceSampleRatePercent, // warn about too high values in prod
				numOTLPMetrics,         // to check if we do not have metrics
				numOTLPTraces,          // to check if we do not have traces
				numPrometheus,          // to check if we do not have metrics
				serviceName,            // OtelSlotServiceName
			}
		case "grpc":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			// we need to know if we are using a server and check if we
			// are also using h2c
			server, serverOk := cfg["server"].(map[string]interface{})
			if serverOk {
				numServices := 0
				svcs, ok := server["services"].([]interface{})
				if ok {
					numServices = len(svcs)
				}
				components[c] = []int{
					numServices, // warn about empty lists of services
				}
			}

		case "validation/response-json-schema":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			p := make([]int, 4)
			schemaCfg, schemaCfgOk := cfg["schema"].(map[string]interface{})
			if schemaCfgOk {
				schemaStr, _ := json.Marshal(schemaCfg)
				p[0] = len(schemaStr)
			}
			errorCfg, errorCfgOk := cfg["error"].(map[string]interface{})
			if errorCfgOk {
				customError, customErrorOk := errorCfg["body"].(string)
				if customErrorOk && customError != "" {
					p[1] = 1
				}
				customErrorCode, customErrorCodeOk := errorCfg["status"].(float64)
				if customErrorCodeOk && customErrorCode > 0 {
					p[2] = int(customErrorCode)
				}
				customErrorType, customErrorTypeOk := errorCfg["content_type"].(string)
				if customErrorTypeOk && customErrorType != "" {
					p[3] = 1
				}
			}
			components[c] = p
		case "modifier/response-body":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			p := make([]int, 6)
			modifiers, ok := cfg["modifiers"].([]interface{})
			if ok {
				p[0] = len(modifiers)
				for i := range modifiers {
					var kind string
					for kind = range modifiers[i].(map[string]interface{}) {
					}
					switch kind {
					case "regexp":
						p[1]++
					case "literal":
						p[2]++
					case "upper":
						p[3]++
					case "lower":
						p[4]++
					case "trim":
						p[5]++
					}
				}
			}
			components[c] = p
		case "modifier/response-headers":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			v1 := 0
			if _, ok := cfg["delete"]; ok {
				v1 = addBit(v1, 0)
			}
			if _, ok := cfg["add"]; ok {
				v1 = addBit(v1, 1)
			}
			if _, ok := cfg["rename"]; ok {
				v1 = addBit(v1, 2)
			}
			if _, ok := cfg["replace"]; ok {
				v1 = addBit(v1, 3)
			}

			components[c] = []int{v1}
		case "websocket":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}

			d := make([]int, 13)

			d[0] = 0
			if f, ok := cfg["disable_otel_metrics"].(bool); ok && f {
				d[0] = addBit(d[0], 0)
			}
			if f, ok := cfg["enable_direct_communication"].(bool); ok && f {
				d[0] = addBit(d[0], 1)
			}
			if f, ok := cfg["return_error_details"].(bool); ok && f {
				d[0] = addBit(d[0], 2)
			}
			if f, ok := cfg["connect_event"].(bool); ok && f {
				d[0] = addBit(d[0], 3)
			}
			if f, ok := cfg["disconnect_event"].(bool); ok && f {
				d[0] = addBit(d[0], 4)
			}

			if f, ok := cfg["read_buffer_size"].(float64); ok && f > 0 {
				d[1] = int(f)
			}
			if f, ok := cfg["write_buffer_size"].(float64); ok && f > 0 {
				d[2] = int(f)
			}
			if f, ok := cfg["message_buffer_size"].(float64); ok && f > 0 {
				d[3] = int(f)
			}
			if f, ok := cfg["max_message_size"].(float64); ok && f > 0 {
				d[4] = int(f)
			}
			if f, ok := cfg["max_retries"].(float64); ok && f > 0 {
				d[5] = int(f)
			}

			if f, ok := cfg["write_wait"].(string); ok && f != "" {
				if dur, err := time.ParseDuration(f); err == nil {
					d[6] = int(dur.Milliseconds())
				}
			}
			if f, ok := cfg["pong_wait"].(string); ok && f != "" {
				if dur, err := time.ParseDuration(f); err == nil {
					d[7] = int(dur.Milliseconds())
				}
			}
			if f, ok := cfg["ping_period"].(string); ok && f != "" {
				if dur, err := time.ParseDuration(f); err == nil {
					d[8] = int(dur.Milliseconds())
				}
			}
			if f, ok := cfg["timeout"].(string); ok && f != "" {
				if dur, err := time.ParseDuration(f); err == nil {
					d[9] = int(dur.Milliseconds())
				}
			}

			if f, ok := cfg["subprotocols"].([]interface{}); ok {
				d[10] = len(f)
			}
			if f, ok := cfg["backoff_strategy"].(string); ok {
				d[WebsocketSlotBackoffStrategy] = enumIndex(f, WebsocketBackoffStrategies)
			}
			if f, ok := cfg["input_headers"].([]interface{}); ok {
				d[WebsocketSlotInputHeaders] = len(f)
			}
			components[c] = d
		case luaproxy.ProxyNamespace, luaproxy.BackendNamespace, luarouter.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			components[c] = parseLua(cfg)
		case httpcache.Namespace:
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			f := 0
			if e, ok := cfg["shared"].(bool); ok && e {
				f = addBit(f, 0)
			}
			if m, ok := cfg["max_items"].(float64); ok && m > 0 {
				f = addBit(f, 1)
			}
			if m, ok := cfg["max_size"].(float64); ok && m > 0 {
				f = addBit(f, 2)
			}
			components[c] = []int{f}
		case "ai/mcp":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}
			if server, ok := cfg["server_name"].(string); ok && server != "" {
				// This is an endpoint, so we just note its presence
				components[c] = []int{}
				continue
			}

			servers, serversFound := cfg["servers"].([]interface{})
			if !serversFound {
				continue
			}
			components[c] = parseMCPServers(servers)
		case "ai/llm":
			cfg, ok := v.(map[string]interface{})
			if !ok {
				components[c] = []int{}
				continue
			}

			components[c] = parseLLM(cfg)
		default:
			components[c] = []int{}
		}
	}
	return components
}

func parseRouter(cfg config.ExtraConfig) int { // skipcq: GO-R1005
	res := 0
	v, ok := cfg["error_body"].(bool)
	if ok && v {
		res = addBit(res, RouterErrorBody)
	}
	// the router only returns a custom body for the 404 and 405 keys
	if eb, ok := cfg["error_body"].(map[string]interface{}); ok && (eb["404"] != nil || eb["405"] != nil) {
		res = addBit(res, RouterErrorBody)
	}

	v, ok = cfg["disable_health"].(bool)
	if ok && v {
		res = addBit(res, RouterDisableHealth)
	}

	v, ok = cfg["disable_access_log"].(bool)
	if ok && v {
		res = addBit(res, RouterDisableAccessLog)
	}

	if _, ok := cfg["health_path"]; ok {
		res = addBit(res, RouterHealthPath)
	}

	v, ok = cfg["return_error_msg"].(bool)
	if ok && v {
		res = addBit(res, RouterErrorMsg)
	}

	v, ok = cfg["disable_redirect_trailing_slash"].(bool)
	if ok && v {
		res = addBit(res, RouterDisableRedirectTrailingSlash)
	}

	v, ok = cfg["disable_redirect_fixed_path"].(bool)
	if ok && v {
		res = addBit(res, RouterDisableRedirectFixedPath)
	}

	v, ok = cfg["remove_extra_slash"].(bool)
	if ok && v {
		res = addBit(res, RouterExtraSlash)
	}

	v, ok = cfg["disable_handle_method_not_allowed"].(bool)
	if ok && v {
		res = addBit(res, RouterHandleMethodNotAllowed)
	}

	v, ok = cfg["disable_path_decoding"].(bool)
	if ok && v {
		res = addBit(res, RouterPathDecoding)
	}

	v, ok = cfg["auto_options"].(bool)
	if ok && v {
		res = addBit(res, RouterAutoOptions)
	}

	v, ok = cfg["forwarded_by_client_ip"].(bool)
	if ok && v {
		res = addBit(res, RouterForwardedByClientIp)
	}

	vs, ok := cfg["remote_ip_headers"].([]interface{})
	if ok && len(vs) > 0 {
		res = addBit(res, RouterRemoteIpHeaders)
	}

	vs, ok = cfg["trusted_proxies"].([]interface{})
	if ok && len(vs) > 0 {
		res = addBit(res, RouterTrustedProxies)
	}

	v, ok = cfg["app_engine"].(bool)
	if ok && v {
		res = addBit(res, RouterAppEngine)
	}

	if v, ok := cfg["max_multipart_memory"].(float64); ok && v > 0 {
		res = addBit(res, RouterMaxMultipartMemory)
	}

	vs, ok = cfg["logger_skip_paths"].([]interface{})
	if ok && len(vs) > 0 {
		res = addBit(res, RouterLoggerSkipPaths)
	}

	v, ok = cfg["hide_version_header"].(bool)
	if ok && v {
		res = addBit(res, RouterHideVersionHeader)
	}

	// use_h2c left the router schema in v2.9 for the root one, but lura's gin router still applies it
	v, ok = cfg["use_h2c"].(bool)
	if ok && v {
		res = addBit(res, RouterUseH2C)
	}

	v, ok = cfg["disable_gzip"].(bool)
	if ok && v {
		res = addBit(res, RouterDisableGzip)
	}

	switch cfg["gzip_profile"] {
	case "speed":
		res = addBit(res, RouterGzipProfileSpeed)
	case "compression":
		res = addBit(res, RouterGzipProfileCompression)
	}

	if v, ok := cfg["decompress_gzip"].(float64); ok && v > 0 {
		res = addBit(res, RouterDecompressGzip)
	}

	if v, ok := cfg["max_payload"].(float64); ok && v > 0 {
		res = addBit(res, RouterMaxPayload)
	}

	return res
}

func parseProxy(cfg config.ExtraConfig) int {
	res := 0
	// strategy replaces the deprecated sequential flag, which is ignored when
	// strategy is set
	strategy, hasStrategy := cfg["strategy"].(string)
	v, ok := cfg["sequential"].(bool)
	if strategy == "sequential" || (!hasStrategy && ok && v) {
		res = addBit(res, ProxySequential)
	}
	if strategy == "fallback" {
		res = addBit(res, ProxyFallback)
	}

	if _, ok := cfg["flatmap_filter"]; ok {
		res = addBit(res, 1)
	}

	v, ok = cfg["shadow"].(bool)
	if ok && v {
		res = addBit(res, 2)
	}

	if _, ok := cfg["combiner"]; ok {
		res = addBit(res, 3)
	}

	if _, ok := cfg["static"]; ok {
		res = addBit(res, 4)
	}

	return res | parseProxyRequestOptions(cfg)
}

// parseProxyRequestOptions returns the proxy bits of the v3 request options:
// decompress_gzip, max_payload, sequential_propagated_params and
// force_sandboxed_request.
func parseProxyRequestOptions(cfg config.ExtraConfig) int {
	res := 0
	if v, ok := cfg["decompress_gzip"].(bool); ok && v {
		res = addBit(res, ProxyDecompressGzip)
	}

	if v, ok := cfg["max_payload"].(float64); ok && v > 0 {
		res = addBit(res, ProxyMaxPayload)
	}

	if _, ok := cfg["sequential_propagated_params"]; ok {
		res = addBit(res, ProxySequentialPropagatedParams)
	}

	if v, ok := cfg["force_sandboxed_request"].(bool); ok && v {
		res = addBit(res, ProxyForceSandboxedRequest)
	}
	return res
}

// parseHTTPClient returns the backend/http/client component: a bitset in slot
// 0 (bit 0 is always set), then the client_tls bitset and min_version.
func parseHTTPClient(cfg map[string]interface{}) []int {
	res := make([]int, 3)
	res[0] = addBit(0, BackendComponentHTTPClient)
	if clientTLS, ok := cfg["client_tls"].(map[string]interface{}); ok {
		res[BackendComponentHTTPClientSlotTLS], res[BackendComponentHTTPClientSlotTLSMinVersion] = parseClientTLS(clientTLS)
	}
	tlsBits := res[BackendComponentHTTPClientSlotTLS]
	if hasBit(tlsBits, ClientTLSAllowInsecureConnections) {
		res[0] = addBit(res[0], BackendComponentHTTPClientAllowInsecureConnections)
	}
	if hasBit(tlsBits, ClientTLSClientCerts) {
		// client certificates for mTLS against the backends
		res[0] = addBit(res[0], BackendComponentHTTPClientCerts)
	}
	if v, ok := cfg["no_redirect"].(bool); ok && v {
		res[0] = addBit(res[0], BackendComponentHTTPClientNoRedirect)
	}
	if v, ok := cfg["send_body_on_redirect"].(bool); ok && v {
		res[0] = addBit(res[0], BackendComponentHTTPClientSendBodyOnRedirect)
	}
	if _, ok := cfg["proxy_address"]; ok {
		// presence only: the address is sensitive
		res[0] = addBit(res[0], BackendComponentHTTPClientProxyAddress)
	}
	return res
}

// parseClientTLS returns the ClientTLS* bitset of a client_tls object and its
// min_version (see TLSVersions). Certificates are only counted as present.
func parseClientTLS(cfg map[string]interface{}) (bits, minVersion int) {
	var cTLS config.ClientTLS
	if err := mapstructure.Decode(cfg, &cTLS); err != nil {
		return 0, 0
	}
	return clientTLSBits(&cTLS)
}

// clientTLSBits returns the ClientTLS* bitset of a client_tls config and its
// min_version (see TLSVersions).
func clientTLSBits(cTLS *config.ClientTLS) (bits, minVersion int) {
	if cTLS.AllowInsecureConnections {
		bits = addBit(bits, ClientTLSAllowInsecureConnections)
	}
	if len(cTLS.ClientCerts) > 0 {
		bits = addBit(bits, ClientTLSClientCerts)
	}
	if len(cTLS.CaCerts) > 0 {
		bits = addBit(bits, ClientTLSCaCerts)
	}
	if cTLS.DisableSystemCaPool {
		bits = addBit(bits, ClientTLSDisableSystemCaPool)
	}
	return bits, enumIndex(cTLS.MinVersion, TLSVersions)
}

// parseLua returns a Lua component: a bitset in slot 0 and the number of
// sources. The pre and post scripts are only noted as present.
func parseLua(cfg map[string]interface{}) []int {
	f := 0
	if _, ok := cfg["pre"].(string); ok {
		f = addBit(f, 0)
	}
	if _, ok := cfg["post"].(string); ok {
		f = addBit(f, 1)
	}
	if v, ok := cfg["live"].(bool); ok && v {
		f = addBit(f, LuaLive)
	}
	if v, ok := cfg["allow_open_libs"].(bool); ok && v {
		f = addBit(f, LuaAllowOpenLibs)
	}
	if v, ok := cfg["skip_next"].(bool); ok && v {
		f = addBit(f, LuaSkipNext)
	}
	res := make([]int, 2)
	res[0] = f
	if v, ok := cfg["sources"].([]interface{}); ok {
		res[LuaSlotSources] = len(v)
	}
	return res
}

// parseMCPServers returns the ai/mcp component of a servers list: the number
// of servers and tools, the number of servers using each option, and the
// number of tools with a workflow, of backends in those workflows and of those
// backends without an ai/* namespace.
func parseMCPServers(servers []interface{}) []int {
	res := make([]int, 9)
	for _, server := range servers {
		server, ok := server.(map[string]interface{})
		if !ok {
			continue
		}
		res[0]++

		if tools, ok := server["tools"].([]interface{}); ok {
			res[1] += len(tools)
			workflows, backends, nonAIBackends := countMCPToolWorkflows(tools)
			res[AiMCPSlotToolWorkflows] += workflows
			res[AiMCPSlotToolWorkflowBackends] += backends
			res[AiMCPSlotToolWorkflowNonAIBackends] += nonAIBackends
		}
		if v, ok := server["stateless"].(bool); ok && v {
			res[AiMCPSlotStateless]++
		}
		if v, ok := server["json_response"].(bool); ok && v {
			res[AiMCPSlotJSONResponse]++
		}
		if _, ok := server["tool_audience_source"].(map[string]interface{}); ok {
			res[AiMCPSlotToolAudienceSource]++
		}
		if v, ok := server["ping_period"].(string); ok {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				res[AiMCPSlotPingPeriod]++
			}
		}
	}
	return res
}

// countMCPToolWorkflows returns how many tools declare a workflow, how many
// backends those workflows have, nested workflows included, and how many of
// those backends have no ai/* namespace and hold no workflow (see
// EndpointSlotNonAIBackends).
func countMCPToolWorkflows(tools []interface{}) (workflows, backends, nonAIBackends int) {
	for _, tool := range tools {
		tool, ok := tool.(map[string]interface{})
		if !ok {
			continue
		}
		w, ok := tool["workflow"].(map[string]interface{})
		if !ok {
			continue
		}
		workflow := parseWorkflow(w, 1)
		if workflow == nil {
			continue
		}
		workflows++
		walkBackends(workflow.Backends, func(b Backend) bool {
			backends++
			if _, holds := b.Components["workflow"]; holds {
				return true
			}
			for ns := range b.Components {
				if strings.HasPrefix(ns, "ai/") {
					return true
				}
			}
			nonAIBackends++
			return true
		})
	}
	return workflows, backends, nonAIBackends
}

// parseLLM returns the ai/llm component: the vendor bit, whether the first
// matching vendor has custom input and output templates, its version bits,
// and the AiLLM* bitset with the generic variant and the stream format.
func parseLLM(cfg map[string]interface{}) []int {
	res := make([]int, 5)
	for i, pr := range AiProviders {
		prCfg, providerFound := cfg[pr[0]].(map[string]interface{})
		if !providerFound {
			continue
		}
		for vi, v := range pr[1:] {
			vCfg, versionFound := prCfg[v].(map[string]interface{})
			if !versionFound {
				continue
			}
			res[0] = addBit(res[0], i)
			res[3] = addBit(res[3], vi)
			if input, ok := vCfg["input_template"].(string); ok && input != "" {
				res[1] = 1
			}
			if output, ok := vCfg["output_template"].(string); ok && output != "" {
				res[2] = 1
			}
		}
		break
	}

	if p, ok := cfg["provider"].(string); ok && p != "" {
		res[AiLLMSlotOptions] = addBit(res[AiLLMSlotOptions], AiLLMProviderReference)
	}
	switch cfg["format"] {
	case "anthropic":
		res[AiLLMSlotOptions] = addBit(res[AiLLMSlotOptions], AiLLMFormatAnthropic)
	case "openai":
		res[AiLLMSlotOptions] = addBit(res[AiLLMSlotOptions], AiLLMFormatOpenAI)
	}
	return res
}

// parseAPIKeys returns the auth/api-keys component of the service (hash,
// strategy, keys) or of an endpoint (roles, client_max_rate, strategy). The
// keys are only counted and salt and propagate_role are presence bits, as they
// are sensitive. identifier is left out.
func parseAPIKeys(cfg map[string]interface{}) []int {
	res := make([]int, 5)
	if nonEmpty(cfg["salt"]) {
		res[0] = addBit(res[0], AuthAPIKeysSalt)
	}
	if nonEmpty(cfg["propagate_role"]) {
		res[0] = addBit(res[0], AuthAPIKeysPropagateRole)
	}
	if f, ok := number(cfg["client_max_rate"]); ok && f > 0 {
		res[0] = addBit(res[0], AuthAPIKeysClientMaxRate)
	}
	if s, ok := cfg["hash"].(string); ok {
		res[AuthAPIKeysSlotHash] = enumIndex(s, AuthAPIKeysHashes)
	}
	if s, ok := cfg["strategy"].(string); ok {
		res[AuthAPIKeysSlotStrategy] = enumIndex(s, AuthAPIKeysStrategies)
	}
	res[AuthAPIKeysSlotKeys] = count(cfg["keys"])
	res[AuthAPIKeysSlotRoles] = count(cfg["roles"])
	return res
}

// parseValidator returns the auth/validator component of an endpoint. The
// issuer, audience, cookie_key and the key sources are sensitive, so they are
// presence bits, and roles, scopes and propagate_claims are only counted.
func parseValidator(cfg map[string]interface{}) []int {
	res := make([]int, 8)
	res[0], res[AuthJoseSlotAlg] = parseJose(cfg)
	for key, bit := range map[string]int{
		"cache":                           AuthValidatorCache,
		"operation_debug":                 AuthValidatorOperationDebug,
		"roles_key_is_nested":             AuthValidatorRolesKeyIsNested,
		"propagate_claims_preserve_array": AuthValidatorPropagateClaimsPreserveArray,
	} {
		if b, _ := cfg[key].(bool); b {
			res[0] = addBit(res[0], bit)
		}
	}
	for key, bit := range map[string]int{
		"issuer":     AuthValidatorIssuer,
		"audience":   AuthValidatorAudience,
		"cookie_key": AuthValidatorCookieKey,
	} {
		if nonEmpty(cfg[key]) {
			res[0] = addBit(res[0], bit)
		}
	}
	// cache_duration is an integer of seconds
	if f, ok := number(cfg["cache_duration"]); ok && f > 0 {
		res[AuthValidatorSlotCacheDuration] = int(f * 1000)
	}
	if s, ok := cfg["key_identify_strategy"].(string); ok {
		res[AuthValidatorSlotKeyIdentifyStrategy] = enumIndex(s, AuthValidatorKeyIdentifyStrategies)
	}
	if s, ok := cfg["scopes_matcher"].(string); ok {
		res[AuthValidatorSlotScopesMatcher] = enumIndex(s, AuthValidatorScopesMatchers)
	}
	res[AuthValidatorSlotRoles] = count(cfg["roles"])
	res[AuthValidatorSlotScopes] = count(cfg["scopes"])
	res[AuthValidatorSlotPropagateClaims] = count(cfg["propagate_claims"])
	return res
}

// parseJose returns the AuthJose* bits and the AuthJoseAlgs index of alg
// shared by auth/validator and auth/signer.
func parseJose(cfg map[string]interface{}) (bits, alg int) {
	if nonEmpty(cfg["jwk_url"]) {
		bits = addBit(bits, AuthJoseJWKURL)
	}
	if nonEmpty(cfg["jwk_local_path"]) {
		bits = addBit(bits, AuthJoseJWKLocalPath)
	}
	if b, _ := cfg["disable_jwk_security"].(bool); b {
		bits = addBit(bits, AuthJoseDisableJWKSecurity)
	}
	if nonEmpty(cfg["secret_url"]) {
		bits = addBit(bits, AuthJoseSecretURL)
	}
	if s, ok := cfg["alg"].(string); ok {
		alg = enumIndex(s, AuthJoseAlgs)
	}
	return bits, alg
}

// number returns v as a float64 when it is a number: JSON configs give a
// float64, and YAML and TOML ones an int or an int64 for integers.
func number(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// nonEmpty reports whether v is a non-empty string, list or object. It notes
// the presence of a sensitive field without reading its value.
func nonEmpty(v interface{}) bool {
	if s, ok := v.(string); ok {
		return s != ""
	}
	return count(v) > 0
}

// count returns the number of entries of v when it is a list or an object,
// and 0 otherwise.
func count(v interface{}) int {
	switch v := v.(type) {
	case []interface{}:
		return len(v)
	case map[string]interface{}:
		return len(v)
	}
	return 0
}

// enumIndex returns the position of v in values plus one, or 0 when v is not
// one of them.
func enumIndex(v string, values []string) int {
	for i, s := range values {
		if s == v {
			return i + 1
		}
	}
	return 0
}

// serverPlugins maps the built-in plugins of plugin/http-server to their bit
// in PluginSlotNames.
var serverPlugins = map[string]int{
	"geoip":          PluginServerGeoIP,
	"url-rewrite":    PluginServerURLRewrite,
	"wildcard":       PluginServerWildcard,
	"ip-filter":      PluginServerIPFilter,
	"jwk-aggregator": PluginServerJWKAggregator,
}

// modifierPlugins maps the built-in plugins of plugin/req-resp-modifier to
// their bit in PluginSlotNames.
var modifierPlugins = map[string]int{
	"ip-filter": PluginModifierIPFilter,
}

// clientPlugins maps the built-in plugins of plugin/http-client to their bit
// in PluginClientSlotNames. Any other name gets the zero value, PluginCustom.
var clientPlugins = map[string]int{
	"http-logger": PluginClientHTTPLogger,
	"wildcard":    PluginClientWildcard,
}

// parsePluginList returns the component of a namespace with a plugins list
// (see PluginSlotNames): the bits of the built-ins used, or PluginCustom for
// any other name, the number of plugins, how many are not built-ins, and the
// bitset of their on_load_error. A config without a plugins list, like the v2
// name list, is only noted as present.
func parsePluginList(v interface{}, builtins map[string]int) []int {
	cfg, ok := v.(map[string]interface{})
	if !ok {
		return []int{}
	}
	plugins, ok := cfg["plugins"].([]interface{})
	if !ok {
		return []int{}
	}

	res := make([]int, 4)
	for _, p := range plugins {
		p, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		// the schema requires a name: an entry without one is not a plugin
		name, ok := p["name"].(string)
		if !ok || name == "" {
			continue
		}
		res[PluginSlotCount]++
		// a name missing from builtins gets the zero value, PluginCustom
		bit, builtin := builtins[name]
		if !builtin {
			res[PluginSlotCustom]++
		}
		res[PluginSlotNames] = addBit(res[PluginSlotNames], bit)
		res[PluginSlotOnLoadError] |= pluginOnLoadError(p["on_load_error"])
	}
	return res
}

// pluginOnLoadError returns the PluginOnLoadError* bit of an on_load_error or
// on_load_default_error value, or 0 when it is unset or unknown.
func pluginOnLoadError(v interface{}) int {
	switch v {
	case "exit":
		return addBit(0, PluginOnLoadErrorExit)
	case "reject":
		return addBit(0, PluginOnLoadErrorReject)
	case "passthrough":
		return addBit(0, PluginOnLoadErrorPassthrough)
	}
	return 0
}

func addBit(x, y int) int {
	return x | (1 << y)
}
