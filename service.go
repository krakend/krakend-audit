package audit

// Service represents a KrakenD configuration as a tree of bitsets representing
// which components and flags are enabled at the KrakenD configuration
type Service struct {
	Details    []int      `json:"d"`
	Agents     []Agent    `json:"a"`
	Endpoints  []Endpoint `json:"e"`
	Components Component  `json:"c"`
}

// Clone returns a deep copy of the service
func (s Service) Clone() Service {
	res := Service{
		Details:    make([]int, len(s.Details)),
		Agents:     make([]Agent, len(s.Agents)),
		Endpoints:  make([]Endpoint, len(s.Endpoints)),
		Components: s.Components.Clone(),
	}
	copy(res.Details, s.Details)
	for i, a := range s.Agents {
		res.Agents[i] = a.Clone()
	}
	for i, e := range s.Endpoints {
		res.Endpoints[i] = e.Clone()
	}
	return res
}

// Agent captures details of the AsyncAgents present at the configuration
type Agent struct {
	Details    []int     `json:"d"`
	Backends   []Backend `json:"b"`
	Components Component `json:"c"`
}

// Clone returns a deep copy of the agent
func (a Agent) Clone() Agent {
	res := Agent{
		Details:    make([]int, len(a.Details)),
		Backends:   make([]Backend, len(a.Backends)),
		Components: a.Components.Clone(),
	}
	copy(res.Details, a.Details)
	for i, b := range a.Backends {
		res.Backends[i] = b.Clone()
	}
	return res
}

// Endpoint captures details of the endpoints present at the configuration
type Endpoint struct {
	Details    []int     `json:"d"`
	Backends   []Backend `json:"b"`
	Components Component `json:"c"`
}

// Clone returns a deep copy of the endpoint
func (e Endpoint) Clone() Endpoint {
	res := Endpoint{
		Details:    make([]int, len(e.Details)),
		Backends:   make([]Backend, len(e.Backends)),
		Components: e.Components.Clone(),
	}
	copy(res.Details, e.Details)
	for i, b := range e.Backends {
		res.Backends[i] = b.Clone()
	}
	return res
}

// Backend captures details of the backends present at the configuration
type Backend struct {
	Details    []int     `json:"d"`
	Components Component `json:"c"`
	// Workflow is the workflow declared in the extra_config of the backend,
	// or nil. Its Details follow the Workflow* layout, not the endpoint one.
	Workflow *Endpoint `json:"w,omitempty"`
}

// Clone returns a deep copy of the backend
func (b Backend) Clone() Backend {
	res := Backend{
		Details:    make([]int, len(b.Details)),
		Components: b.Components.Clone(),
	}
	copy(res.Details, b.Details)
	if b.Workflow != nil {
		w := b.Workflow.Clone()
		res.Workflow = &w
	}
	return res
}

// Component captures details of the extra configuration sections
type Component map[string][]int

// Clone returns a deep copy of the set of components
func (c Component) Clone() Component {
	res := Component{}
	for i, vs := range c {
		res[i] = make([]int, len(vs))
		copy(res[i], vs)
	}
	return res
}

// AiProviders lists the ai/llm vendors and their versions. The index of a
// vendor is its bit in slot 0 and the index of a version is its bit in slot 3,
// so only append to this list.
var AiProviders = [][]string{
	{"gemini", "v1beta"},
	{"openai", "v1"},
	{"mistral", "v1"},
	{"anthropic", "v1"},
	{"bedrock", "v1"},
	{"alibaba", "v1"},
}

// AiLLMSlotOptions is the slot of the ai/llm component holding the AiLLM*
// bitset.
const AiLLMSlotOptions = 4

const (
	// AiLLMProviderReference is set when the backend uses the generic variant,
	// a provider declared in ai/providers, instead of a vendor block.
	AiLLMProviderReference = iota
	AiLLMFormatAnthropic
	AiLLMFormatOpenAI
)

// Slots of the ai/mcp component when it declares servers. Slot 0 is the number
// of servers and slot 1 the number of tools; the rest count servers.
const (
	AiMCPSlotStateless          = 2
	AiMCPSlotJSONResponse       = 3
	AiMCPSlotToolAudienceSource = 4
	AiMCPSlotPingPeriod         = 5
)

// Slots of the ai/mcp component counting the tools that declare a workflow
// and the backends in those workflows, nested workflows included. The last
// one counts the backends of those workflows without an ai/* namespace, like
// EndpointSlotNonAIBackends does: a backend holding a workflow is not counted.
const (
	AiMCPSlotToolWorkflows             = 6
	AiMCPSlotToolWorkflowBackends      = 7
	AiMCPSlotToolWorkflowNonAIBackends = 8
)

// Slots of the Details of a workflow (Backend.Workflow). Whether it calls its
// backends sequentially is in its proxy component (ProxySequential).
const (
	WorkflowSlotBackends = 0 // number of backends of the workflow
	WorkflowSlotDepth    = 1 // 1 for a workflow in a backend of an endpoint or agent, 2 for one nested in it, and so on
)

// TLSVersions lists the values of min_version. A version is stored as its
// index plus one, and 0 means unset or unknown.
var TLSVersions = []string{"SSL3.0", "TLS10", "TLS11", "TLS12", "TLS13"}

// WebsocketBackoffStrategies lists the values of websocket.backoff_strategy.
// A strategy is stored as its index plus one, and 0 means unset or unknown.
var WebsocketBackoffStrategies = []string{"linear", "linear-jitter", "exponential", "exponential-jitter", "fallback"}

const (
	ServicePlugin = iota
	ServiceSequentialStart
	ServiceDebug
	ServiceAllowInsecureConnections
	ServiceDisableStrictREST
	ServiceHasTLS
	ServiceTLSEnabled
	ServiceTLSEnableMTLS
	ServiceTLSDisableSystemCaPool
	ServiceTLSCaCerts
	ServiceEcho
	ServiceUseH2C
	ServiceTLSPrivPubKey
	ServiceHasName
)

// Slots of Service.Details after the Service* bitset in slot 0.
const (
	ServiceSlotTLSKeys             = 1 // number of entries in tls.keys
	ServiceSlotTLSMinVersion       = 2 // tls.min_version, see TLSVersions
	ServiceSlotClientTLS           = 3 // ClientTLS* bitset of the root client_tls
	ServiceSlotClientTLSMinVersion = 4 // root client_tls.min_version, see TLSVersions
)

// EndpointSlotFlags is the slot of Endpoint.Details holding the EndpointFlag*
// bitset. Slots 0 to 5 are the output encoding, the number of
// input_query_strings and input_headers, the timeout in milliseconds, the
// BitEndpoint* wildcards and the number of unsafe backend methods. Payloads
// of v2.0.1 and older have no slot 6: read a missing slot as unknown, not as
// a normal endpoint.
const EndpointSlotFlags = 6

// Bits of the EndpointSlotFlags slot. EndpointFlagAI is set when any of the
// next three is: the endpoint is an AI endpoint, as the gateway classifies it
// for AI-only licenses. Those three say where an ai/* namespace was found, and
// more than one can be set. Bits 4 to 7 point at the ways around that
// classification, and are not in payloads of the versions without them. "Any
// backend" includes the backends of nested workflows at any depth.
const (
	EndpointFlagAI           = iota
	EndpointFlagAIOnEndpoint // in the extra_config of the endpoint
	EndpointFlagAIOnBackend  // in the extra_config of a backend of the endpoint
	EndpointFlagAIInWorkflow // in the extra_config of a backend of a workflow, at any depth
	// EndpointFlagAICheapOnly is set on an AI endpoint without ai/llm or
	// ai/router on any backend and without ai/mcp on the endpoint: only
	// components like ai/semantic-cache, ai/prompt-guard or ai/governance.
	EndpointFlagAICheapOnly
	// EndpointFlagConditionalMixed is set when any backend has
	// backend/conditional, a backend has an ai/* namespace, and the
	// EndpointSlotNonAIBackends count is above 0.
	EndpointFlagConditionalMixed
	// EndpointFlagLuaHTTPResponse is set when a Lua pre or post script of the
	// endpoint, of any backend or of any workflow contains http_response.
	EndpointFlagLuaHTTPResponse
	// EndpointFlagHTTPClientPlugin is set when any backend has
	// plugin/http-client.
	EndpointFlagHTTPClientPlugin
)

// EndpointSlotNonAIBackends is the slot of Endpoint.Details with the number of
// backends without an ai/* namespace. A backend holding a workflow makes no
// call of its own, so it is not counted: the backends of its workflow are, at
// any depth. Payloads of the versions without it have 7 slots or fewer.
const EndpointSlotNonAIBackends = 7

const (
	EncodingNOOP = iota
	EncodingJSON
	EncodingSAFEJSON
	EncodingSTRING
	EncodingRSS
	EncodingXML
	EncodingOther
)

const (
	BackendAllow = iota + EncodingOther + 1
	BackendDeny
	BackendMapping
	BackendGroup
	BackendTarget
	BackendIsCollection
	BackendHeadersToPass
	BackendQuery
)

const (
	RouterErrorBody = iota
	RouterDisableHealth
	RouterDisableAccessLog
	RouterHealthPath
	RouterErrorMsg
	RouterDisableRedirectTrailingSlash
	RouterDisableRedirectFixedPath
	RouterExtraSlash
	RouterHandleMethodNotAllowed
	RouterPathDecoding
	RouterAutoOptions
	RouterForwardedByClientIp
	RouterRemoteIpHeaders
	RouterTrustedProxies
	RouterAppEngine
	RouterMaxMultipartMemory
	RouterLoggerSkipPaths
	RouterHideVersionHeader
	RouterUseH2C
	RouterDisableGzip
	RouterGzipProfileSpeed
	RouterGzipProfileCompression
	RouterDecompressGzip
	RouterMaxPayload
)

// Bits of the proxy component. Bits 0 to 5 are sequential, flatmap_filter,
// shadow, combiner, static and fallback.
const (
	ProxyDecompressGzip = iota + 6
	ProxyMaxPayload
	ProxySequentialPropagatedParams
	ProxyForceSandboxedRequest
)

// RatelimitRouterStrategyParam is the bit of qos/ratelimit/router set by
// strategy "param". Bits 0 to 3 are max_rate, client_max_rate, and the
// strategies "ip" and "header".
const RatelimitRouterStrategyParam = 4

// OtelSlotServiceName is the slot of telemetry/opentelemetry that is 1 when
// service_name is set.
const OtelSlotServiceName = 5

// BotDetectorSlotEmptyUserAgentIsBot is the slot of security/bot-detector that
// is 1 when empty_user_agent_is_bot is set.
const BotDetectorSlotEmptyUserAgentIsBot = 4

// Slots of the websocket component after the eleven existing ones.
const (
	WebsocketSlotBackoffStrategy = 11 // see WebsocketBackoffStrategies
	WebsocketSlotInputHeaders    = 12 // number of input_headers
)

// Bits of the Lua components (modifier/lua-endpoint, modifier/lua-proxy and
// modifier/lua-backend). Bits 0 and 1 are pre and post.
const (
	LuaLive = iota + 2
	LuaAllowOpenLibs
	LuaSkipNext
)

// LuaSlotSources is the slot of the Lua components with the number of sources.
const LuaSlotSources = 1

const (
	BackendComponentHTTPClient = iota
	BackendComponentHTTPClientAllowInsecureConnections
	BackendComponentHTTPClientCerts
	BackendComponentHTTPClientNoRedirect
	BackendComponentHTTPClientSendBodyOnRedirect
	BackendComponentHTTPClientProxyAddress
)

// Slots of backend/http/client after its bitset in slot 0.
const (
	BackendComponentHTTPClientSlotTLS           = 1 // ClientTLS* bitset of client_tls
	BackendComponentHTTPClientSlotTLSMinVersion = 2 // client_tls.min_version, see TLSVersions
)

// Bits of a client_tls object, as clientTLSBits returns them.
const (
	ClientTLSAllowInsecureConnections = iota
	ClientTLSClientCerts
	ClientTLSCaCerts
	ClientTLSDisableSystemCaPool
)

// Bits of slot 0 of the proxy component. Bits 1 to 4 are flatmap_filter,
// shadow, combiner and static.
const (
	ProxySequential = 0
	ProxyFallback   = 5
)

// Bits of slot 0 of the auth/basic component
const (
	AuthBasicConfigured   = iota
	AuthBasicHtpasswdPath // htpasswd_path is set
)

// AuthBasicSlotUsers is the slot of auth/basic with the number of users.
const AuthBasicSlotUsers = 1

// AuthAPIKeysHashes lists the values of auth/api-keys hash. A hash is stored
// as its index plus one, and 0 means unset or unknown.
var AuthAPIKeysHashes = []string{"plain", "fnv128", "sha256", "sha1"}

// AuthAPIKeysStrategies lists the values of auth/api-keys strategy. A strategy
// is stored as its index plus one, and 0 means unset or unknown.
var AuthAPIKeysStrategies = []string{"header", "query_string"}

// Bits of slot 0 of the auth/api-keys component. The service and the endpoint
// use the same layout: the slots and bits of the other scope stay at 0.
const (
	AuthAPIKeysSalt          = iota // service: salt is set
	AuthAPIKeysPropagateRole        // service: propagate_role is set
	AuthAPIKeysClientMaxRate        // endpoint: client_max_rate is above 0
)

// Slots of auth/api-keys after its bitset in slot 0.
const (
	AuthAPIKeysSlotHash     = 1 // service: hash, see AuthAPIKeysHashes
	AuthAPIKeysSlotStrategy = 2 // strategy of the service, or the override of the endpoint, see AuthAPIKeysStrategies
	AuthAPIKeysSlotKeys     = 3 // service: number of keys
	AuthAPIKeysSlotRoles    = 4 // endpoint: number of roles
)

// AuthJoseAlgs lists the values of alg of auth/validator and auth/signer. An
// alg is stored as its index plus one, and 0 means unset or unknown.
var AuthJoseAlgs = []string{
	"EdDSA", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
	"ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
}

// Bits of slot 0 shared by auth/validator and auth/signer.
const (
	AuthJoseJWKURL             = iota // jwk_url is set
	AuthJoseJWKLocalPath              // jwk_local_path is set
	AuthJoseDisableJWKSecurity        // disable_jwk_security is true
	AuthJoseSecretURL                 // secret_url is set: jwk_local_path is an encrypted file
)

// AuthJoseSlotAlg is the slot of auth/validator and auth/signer with their
// alg, see AuthJoseAlgs.
const AuthJoseSlotAlg = 1

// Bits of slot 0 of the endpoint auth/validator. Bits 0 to 3 are the
// AuthJose* ones. The service auth/validator only holds
// shared_cache_duration, which is sensitive, so Parse notes it as present only.
const (
	AuthValidatorCache                        = iota + 4 // cache is true
	AuthValidatorOperationDebug                          // operation_debug is true
	AuthValidatorRolesKeyIsNested                        // roles_key_is_nested is true
	AuthValidatorPropagateClaimsPreserveArray            // propagate_claims_preserve_array is true
	AuthValidatorIssuer                                  // issuer is set
	AuthValidatorAudience                                // audience has entries
	AuthValidatorCookieKey                               // cookie_key is set
)

// AuthValidatorKeyIdentifyStrategies lists the values of auth/validator
// key_identify_strategy. A strategy is stored as its index plus one, and 0
// means unset or unknown.
var AuthValidatorKeyIdentifyStrategies = []string{"kid", "x5t", "x5t#S256", "kid_x5t"}

// AuthValidatorScopesMatchers lists the values of auth/validator
// scopes_matcher. A matcher is stored as its index plus one, and 0 means unset
// or unknown.
var AuthValidatorScopesMatchers = []string{"any", "all"}

// Slots of auth/validator after AuthJoseSlotAlg.
const (
	AuthValidatorSlotCacheDuration       = 2 // cache_duration in milliseconds, 0 when unset
	AuthValidatorSlotKeyIdentifyStrategy = 3 // see AuthValidatorKeyIdentifyStrategies
	AuthValidatorSlotScopesMatcher       = 4 // see AuthValidatorScopesMatchers
	AuthValidatorSlotRoles               = 5 // number of roles
	AuthValidatorSlotScopes              = 6 // number of scopes
	AuthValidatorSlotPropagateClaims     = 7 // number of propagate_claims
)

// AuthSignerFull is the bit of slot 0 of auth/signer set when full is true.
// Bits 0 to 3 are the AuthJose* ones.
const AuthSignerFull = 4

// AuthSignerSlotKeysToSign is the slot of auth/signer with the number of
// keys_to_sign. Slot 1 is AuthJoseSlotAlg.
const AuthSignerSlotKeysToSign = 2

// Bits of slot 0 of auth/gcp. With neither credentials bit set, the backend
// uses the default credentials of the environment. Both can be set.
const (
	AuthGCPCredentialsFile = iota // credentials_file is set
	AuthGCPCredentialsJSON        // credentials_json is set: a secret sits in the config
	AuthGCPCustomClaims           // custom_claims has entries
)

// Bits of slot 0 of auth/aws-sigv4.
const (
	AuthAWSSigV4AssumeRoleARN = iota // assume_role_arn is set
	AuthAWSSigV4Debug                // debug is true
)

// AuthClientCredentialsEndpointParams is the bit of slot 0 of
// auth/client-credentials set when endpoint_params has entries.
const AuthClientCredentialsEndpointParams = 0

const (
	PluginServiceNamespace    = "plugin"
	PluginHandlerNamespace    = "plugin/http-server"
	PluginClientNamespace     = "plugin/http-client"
	PluginModifierNamespace   = "plugin/req-resp-modifier"
	PluginMiddlewareNamespace = "plugin/middleware"
)

// Bits of the on_load_error and on_load_default_error values of the plugin
// components.
const (
	PluginOnLoadErrorExit = iota
	PluginOnLoadErrorReject
	PluginOnLoadErrorPassthrough
)

// PluginServiceSlotOnLoadDefaultError is the slot of the plugin component with
// the PluginOnLoadError* bit of on_load_default_error, 0 when unset.
const PluginServiceSlotOnLoadDefaultError = 0

// Slots of the components holding a plugins list: plugin/http-server,
// plugin/req-resp-modifier and plugin/middleware.
const (
	PluginSlotNames       = 0 // bitset of the plugin names, see PluginCustom
	PluginSlotCount       = 1 // number of plugins
	PluginSlotCustom      = 2 // number of plugins that are not built-ins
	PluginSlotOnLoadError = 3 // PluginOnLoadError* bitset of their on_load_error
)

// PluginCustom is the bit of PluginSlotNames set by a plugin that is not a
// built-in. plugin/middleware has no built-ins, so it is the only bit there.
const PluginCustom = 0

// Bits of PluginSlotNames of plugin/http-server for its built-in plugins. Bits
// 1, 2, 4 and 6 were static-filesystem, basic-auth, redis-ratelimit and
// virtualhost, which KrakenD 3.0 removed: do not reuse them.
const (
	PluginServerGeoIP         = 3
	PluginServerURLRewrite    = 5
	PluginServerWildcard      = 7
	PluginServerIPFilter      = 8
	PluginServerJWKAggregator = 9
)

// PluginModifierIPFilter is the bit of PluginSlotNames of
// plugin/req-resp-modifier set by its built-in ip-filter. Bits 1 and 2 were
// response-schema-validator and content-replacer, which KrakenD 3.0 removed:
// do not reuse them.
const PluginModifierIPFilter = 3

// Slots of plugin/http-client, which holds a single plugin. Slot 0 is always
// 0: older payloads carry there the id of a v2 built-in (1 no-redirect, 2
// http-logger, 3 static-filesystem, 4 http-proxy), so it is not reused.
const (
	PluginClientSlotOnLoadError = 1 // PluginOnLoadError* bit of its on_load_error
	PluginClientSlotNames       = 2 // PluginCustom or the PluginClient* bit of a built-in
)

// Bits of PluginClientSlotNames for the built-in plugins of plugin/http-client.
// Bits 1, 3 and 4 stay unused, so that no bit has the number of a v2 id.
const (
	PluginClientHTTPLogger = 2
	PluginClientWildcard   = 5
)
