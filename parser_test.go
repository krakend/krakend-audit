package audit

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/encoding"
	"github.com/luraproject/lura/v3/proxy"
	router "github.com/luraproject/lura/v3/router/gin"
)

func TestParse(t *testing.T) {
	cfg, err := config.NewParser().Parse("./tests/example1.json")
	if err != nil {
		t.Error(err.Error())
	}
	cfg.AllowInsecureConnections = true
	cfg.TLS.EnableMTLS = true
	cfg.TLS.DisableSystemCaPool = true
	cfg.TLS.CaCerts = []string{"path/to/cacert"}
	cfg.ExtraConfig[router.Namespace] = map[string]interface{}{
		"error_body": map[string]interface{}{
			"404": map[string]interface{}{"msg": "not found"},
		},
		"disable_health":                    true,
		"disable_access_log":                true,
		"health_path":                       "/health",
		"return_error_msg":                  true,
		"disable_redirect_trailing_slash":   true,
		"disable_redirect_fixed_path":       true,
		"remove_extra_slash":                true,
		"disable_handle_method_not_allowed": true,
		"disable_path_decoding":             true,
		"auto_options":                      true,
		"forwarded_by_client_ip":            true,
		"remote_ip_headers":                 []interface{}{"x-header-a"},
		"trusted_proxies":                   []interface{}{"1.1.1.1"},
		"app_engine":                        true,
		"max_multipart_memory":              10.0,
		"logger_skip_paths":                 []interface{}{"/health"},
		"hide_version_header":               true,
	}
	cfg.Endpoints[0].OutputEncoding = encoding.SAFE_JSON
	cfg.Endpoints[0].Backend[0].Target = "foo"
	cfg.Endpoints[0].Backend[0].IsCollection = true
	cfg.Normalize()

	result := Parse(&cfg)

	if len(result.Endpoints) != len(cfg.Endpoints) {
		t.Errorf("unexpected number of endpoints. have: %d, want: %d", len(result.Endpoints), len(cfg.Endpoints))
	}

	if len(result.Agents) != len(cfg.AsyncAgents) {
		t.Errorf("unexpected number of agents. have: %d, want: %d", len(result.Agents), len(cfg.AsyncAgents))
	}

	if len(result.Details) != 5 {
		t.Errorf("unexpected number of details. have: %d, want: 5", len(result.Details))
		return
	}

	if result.Details[0] != 8124 {
		t.Errorf("unexpected service details. have: %d, want: 4028", result.Details[0])
	}

	// every router flag set above, from RouterErrorBody to RouterHideVersionHeader
	if r := result.Components[router.Namespace]; len(r) != 1 || r[0] != 1<<(RouterHideVersionHeader+1)-1 {
		t.Errorf("unexpected router component. have: %v, want: [%d]", r, 1<<(RouterHideVersionHeader+1)-1)
	}

	if len(result.Endpoints[0].Details) != 8 {
		t.Errorf("unexpected number of endpoint details. have: %d, want: 8", len(result.Endpoints[0].Details))
		return
	}

	for i, v := range []int{4, 0, 0, 140000} {
		if result.Endpoints[0].Details[i] != v {
			t.Errorf("unexpected endpoint details. have: %d, want: %d", result.Endpoints[0].Details[i], v)
		}
	}

	if len(result.Endpoints[0].Backends[0].Details) != 1 {
		t.Errorf("unexpected number of backend details. have: %d, want: 1", len(result.Endpoints[0].Backends[0].Details))
		return
	}

	if result.Endpoints[0].Backends[0].Details[0] != 6208 {
		t.Errorf("unexpected backend details. have: %d, want: 6208", result.Endpoints[0].Backends[0].Details[0])
	}
}

func Test_parseProxy(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.ExtraConfig
		want int
	}{
		{"empty", config.ExtraConfig{}, 0},
		{"sequential flag", config.ExtraConfig{"sequential": true}, 1 << ProxySequential},
		{"sequential strategy", config.ExtraConfig{"strategy": "sequential"}, 1 << ProxySequential},
		{"fallback strategy", config.ExtraConfig{"strategy": "fallback"}, 1 << ProxyFallback},
		{"parallel strategy", config.ExtraConfig{"strategy": "parallel"}, 0},
		{"strategy wins over the flag", config.ExtraConfig{"strategy": "parallel", "sequential": true}, 0},
	} {
		if have := parseProxy(tc.cfg); have != tc.want {
			t.Errorf("%s: have %d, want %d", tc.name, have, tc.want)
		}
	}
}

func TestParseRouter_errorBodyAndGzipProfile(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.ExtraConfig
		want int
	}{
		{"error_body before v3", config.ExtraConfig{"error_body": true}, addBit(0, RouterErrorBody)},
		{"empty error_body", config.ExtraConfig{"error_body": map[string]interface{}{}}, 0},
		{"error_body with a comment only", config.ExtraConfig{"error_body": map[string]interface{}{"@comment": "no body"}}, 0},
		{"error_body with 404", config.ExtraConfig{"error_body": map[string]interface{}{"404": map[string]interface{}{"msg": "not found"}}}, addBit(0, RouterErrorBody)},
		{"error_body with 405", config.ExtraConfig{"error_body": map[string]interface{}{"405": map[string]interface{}{"msg": "not allowed"}}}, addBit(0, RouterErrorBody)},
		{"gzip_profile balanced", config.ExtraConfig{"gzip_profile": "balanced"}, 0},
		{"gzip_profile compression", config.ExtraConfig{"gzip_profile": "compression"}, addBit(0, RouterGzipProfileCompression)},
	} {
		if got := parseRouter(tc.cfg); got != tc.want {
			t.Errorf("%s: have %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestParse_rootClientTLS(t *testing.T) {
	d := Parse(&config.ServiceConfig{ClientTLS: &config.ClientTLS{
		AllowInsecureConnections: true,
		CaCerts:                  []string{"ca.pem"},
		DisableSystemCaPool:      true,
		ClientCerts:              []config.ClientTLSCert{{Certificate: "cert.pem", PrivateKey: "key.pem"}},
		MinVersion:               "TLS13",
	}}).Details
	wantBits := addBit(addBit(addBit(addBit(0, ClientTLSAllowInsecureConnections), ClientTLSClientCerts), ClientTLSCaCerts), ClientTLSDisableSystemCaPool)
	if d[ServiceSlotClientTLS] != wantBits {
		t.Errorf("client_tls bits: have %d, want %d", d[ServiceSlotClientTLS], wantBits)
	}
	if want := enumIndex("TLS13", TLSVersions); d[ServiceSlotClientTLSMinVersion] != want {
		t.Errorf("client_tls min_version: have %d, want %d", d[ServiceSlotClientTLSMinVersion], want)
	}
	if !hasBit(d[0], ServiceAllowInsecureConnections) {
		t.Error("allow_insecure_connections not reported in slot 0")
	}
}

func Test_parseComponents_authBasic(t *testing.T) {
	c := parseComponents(config.ExtraConfig{"auth/basic": map[string]interface{}{}})
	if v := c["auth/basic"]; len(v) != 2 || v[0] != 1<<AuthBasicConfigured {
		t.Errorf("unexpected auth/basic: %v", v)
	}

	c = parseComponents(config.ExtraConfig{"auth/basic": true})
	if v, ok := c["auth/basic"]; !ok || len(v) != 0 {
		t.Errorf("unexpected auth/basic for a non object: %v", v)
	}
}

func Test_parseComponents_auth(t *testing.T) {
	type obj = map[string]interface{}
	type list = []interface{}
	for name, tc := range map[string]struct {
		ns   string
		cfg  interface{}
		want []int
	}{
		"basic empty": {"auth/basic", obj{}, []int{flagBits(AuthBasicConfigured), 0}},
		"basic htpasswd and users": {"auth/basic", obj{
			"htpasswd_path": "/etc/krakend/.htpasswd",
			"users":         obj{"admin": "$2y$05$hash", "ops": "$2y$05$hash"},
		}, []int{flagBits(AuthBasicConfigured, AuthBasicHtpasswdPath), 2}},
		"basic empty path and bad users": {"auth/basic", obj{
			"htpasswd_path": "",
			"users":         "admin",
		}, []int{flagBits(AuthBasicConfigured), 0}},

		"api-keys service": {"auth/api-keys", obj{
			"hash":           "sha1",
			"strategy":       "header",
			"identifier":     "X-Key",
			"salt":           "salt",
			"propagate_role": "X-Role",
			"keys":           list{obj{"key": "a", "roles": list{"r"}}, obj{"key": "b"}},
		}, []int{flagBits(AuthAPIKeysSalt, AuthAPIKeysPropagateRole), 4, 1, 2, 0}},
		"api-keys endpoint": {"auth/api-keys", obj{
			"roles":           list{"a", "b", "c"},
			"client_max_rate": 5.0,
			"strategy":        "query_string",
			"identifier":      "key",
		}, []int{flagBits(AuthAPIKeysClientMaxRate), 0, 2, 0, 3}},
		"api-keys endpoint from YAML": {"auth/api-keys", obj{
			"client_max_rate": 5,
		}, []int{flagBits(AuthAPIKeysClientMaxRate), 0, 0, 0, 0}},
		"api-keys unknown values": {"auth/api-keys", obj{
			"hash":            "md5",
			"strategy":        "cookie",
			"salt":            "",
			"propagate_role":  "",
			"client_max_rate": 0.0,
			"keys":            "a",
			"roles":           "a",
		}, []int{0, 0, 0, 0, 0}},

		"validator remote": {"auth/validator", obj{
			"alg":                             "PS512",
			"jwk_url":                         "https://idp/jwks.json",
			"cache":                           true,
			"cache_duration":                  900.0,
			"operation_debug":                 true,
			"roles_key_is_nested":             true,
			"propagate_claims_preserve_array": true,
			"issuer":                          "https://idp/",
			"audience":                        list{"api"},
			"cookie_key":                      "token",
			"key_identify_strategy":           "kid_x5t",
			"scopes_matcher":                  "any",
			"roles":                           list{"a", "b"},
			"scopes":                          list{"read", "write", "admin"},
			"propagate_claims":                list{list{"sub", "x-user"}, list{"aud", "x-aud"}},
		}, []int{
			flagBits(AuthJoseJWKURL, AuthValidatorCache, AuthValidatorOperationDebug,
				AuthValidatorRolesKeyIsNested, AuthValidatorPropagateClaimsPreserveArray,
				AuthValidatorIssuer, AuthValidatorAudience, AuthValidatorCookieKey),
			13, 900000, 4, 1, 2, 3, 2,
		}},
		"validator local": {"auth/validator", obj{
			"alg":                  "HS256",
			"jwk_local_path":       "./jwk.json",
			"disable_jwk_security": true,
		}, []int{flagBits(AuthJoseJWKLocalPath, AuthJoseDisableJWKSecurity), 2, 0, 0, 0, 0, 0, 0}},
		"validator unknown values": {"auth/validator", obj{
			"alg":                   "none",
			"jwk_url":               "",
			"cache":                 "true",
			"cache_duration":        "15m",
			"key_identify_strategy": "jku",
			"scopes_matcher":        "some",
			"issuer":                "",
			"audience":              list{},
			"roles":                 "admin",
		}, []int{0, 0, 0, 0, 0, 0, 0, 0}},
		"validator with a stray shared_cache_duration": {"auth/validator", obj{
			"shared_cache_duration": 900.0,
			"disable_jwk_security":  true,
		}, []int{flagBits(AuthJoseDisableJWKSecurity), 0, 0, 0, 0, 0, 0, 0}},
		"validator encrypted local": {"auth/validator", obj{
			"jwk_local_path": "./jwk.json.enc",
			"secret_url":     "base64key://smGbjm71Nxd1Ig5FS0wj9SlbzAIrnolCz9bQQ6uAhl4=",
			"cypher_key":     "AQEDAHj...",
		}, []int{flagBits(AuthJoseJWKLocalPath, AuthJoseSecretURL), 0, 0, 0, 0, 0, 0, 0}},
		"validator from YAML or TOML": {"auth/validator", obj{
			"cache_duration": int64(900),
		}, []int{0, 0, 900000, 0, 0, 0, 0, 0}},

		"signer remote": {"auth/signer", obj{
			"alg":          "ES384",
			"kid":          "sim2",
			"jwk_url":      "https://keys/private.json",
			"full":         true,
			"keys_to_sign": list{"access_token", "refresh_token", "id_token"},
		}, []int{flagBits(AuthJoseJWKURL, AuthSignerFull), 9, 3}},
		"signer local": {"auth/signer", obj{
			"alg":                  "RS256",
			"kid":                  "sim2",
			"jwk_local_path":       "./private.json",
			"disable_jwk_security": true,
			"keys_to_sign":         list{"access_token"},
		}, []int{flagBits(AuthJoseJWKLocalPath, AuthJoseDisableJWKSecurity), 5, 1}},
		"signer encrypted local": {"auth/signer", obj{
			"alg":            "RS256",
			"jwk_local_path": "./private.json.enc",
			"secret_url":     "awskms://keyID",
			"cypher_key":     "AQEDAHj...",
		}, []int{flagBits(AuthJoseJWKLocalPath, AuthJoseSecretURL), 5, 0}},

		"gcp default credentials": {"auth/gcp", obj{"audience": "https://svc"}, []int{0}},
		"gcp credentials file":    {"auth/gcp", obj{"audience": "https://svc", "credentials_file": "/gcp.json"}, []int{flagBits(AuthGCPCredentialsFile)}},
		"gcp inline credentials": {"auth/gcp", obj{
			"audience":         "https://svc",
			"credentials_json": obj{"type": "service_account"},
			"custom_claims":    obj{"team": "platform"},
		}, []int{flagBits(AuthGCPCredentialsJSON, AuthGCPCustomClaims)}},
		"gcp both credentials": {"auth/gcp", obj{
			"credentials_file": "/gcp.json",
			"credentials_json": obj{"type": "service_account"},
		}, []int{flagBits(AuthGCPCredentialsFile, AuthGCPCredentialsJSON)}},
		"gcp empty objects": {"auth/gcp", obj{"credentials_json": obj{}, "custom_claims": obj{}}, []int{0}},

		"aws-sigv4 plain":            {"auth/aws-sigv4", obj{"region": "eu-west-1", "service": "lambda"}, []int{0}},
		"aws-sigv4 role and debug":   {"auth/aws-sigv4", obj{"assume_role_arn": "arn:aws:iam::1:role/r", "debug": true}, []int{flagBits(AuthAWSSigV4AssumeRoleARN, AuthAWSSigV4Debug)}},
		"aws-sigv4 unset role":       {"auth/aws-sigv4", obj{"assume_role_arn": "", "debug": "true"}, []int{0}},
		"client-credentials plain":   {"auth/client-credentials", obj{"client_id": "id", "client_secret": "s", "token_url": "u"}, []int{0}},
		"client-credentials params":  {"auth/client-credentials", obj{"endpoint_params": obj{"audience": list{"b"}}}, []int{flagBits(AuthClientCredentialsEndpointParams)}},
		"ntlm is only noted present": {"auth/ntlm", obj{"user": "u", "password": "p"}, []int{}},
	} {
		t.Run(name, func(t *testing.T) {
			c := parseComponents(config.ExtraConfig{tc.ns: tc.cfg})
			if have := c[tc.ns]; !reflect.DeepEqual(have, tc.want) {
				t.Errorf("have %v, want %v", have, tc.want)
			}
		})
	}

	for _, ns := range []string{
		"auth/basic", "auth/api-keys", "auth/validator", "auth/signer",
		"auth/gcp", "auth/aws-sigv4", "auth/client-credentials",
	} {
		t.Run(ns+" non object", func(t *testing.T) {
			c := parseComponents(config.ExtraConfig{ns: true})
			if have, ok := c[ns]; !ok || len(have) != 0 {
				t.Errorf("have %v (present: %v), want []", have, ok)
			}
		})
	}
}

// TestParse_authValidatorScope checks that the service auth/validator is only
// noted as present, whatever it holds, and an endpoint one is always parsed.
func TestParse_authValidatorScope(t *testing.T) {
	validator := map[string]interface{}{"disable_jwk_security": true}
	s := Parse(&config.ServiceConfig{
		ExtraConfig: config.ExtraConfig{"auth/validator": validator},
		Endpoints: []*config.EndpointConfig{{
			Endpoint:    "/foo",
			ExtraConfig: config.ExtraConfig{"auth/validator": validator},
		}},
	})
	if have, ok := s.Components["auth/validator"]; !ok || len(have) != 0 {
		t.Errorf("service: have %v (present: %v), want []", have, ok)
	}
	want := []int{flagBits(AuthJoseDisableJWKSecurity), 0, 0, 0, 0, 0, 0, 0}
	if have := s.Endpoints[0].Components["auth/validator"]; !reflect.DeepEqual(have, want) {
		t.Errorf("endpoint: have %v, want %v", have, want)
	}
}

// TestAuthLayout_wire pins the bits and slots of the auth components, which
// the decoder reads by number: changing one breaks the payloads already sent.
func TestAuthLayout_wire(t *testing.T) {
	for name, tc := range map[string][2]int{
		"AuthBasicConfigured":                       {AuthBasicConfigured, 0},
		"AuthBasicHtpasswdPath":                     {AuthBasicHtpasswdPath, 1},
		"AuthBasicSlotUsers":                        {AuthBasicSlotUsers, 1},
		"AuthAPIKeysSalt":                           {AuthAPIKeysSalt, 0},
		"AuthAPIKeysPropagateRole":                  {AuthAPIKeysPropagateRole, 1},
		"AuthAPIKeysClientMaxRate":                  {AuthAPIKeysClientMaxRate, 2},
		"AuthAPIKeysSlotHash":                       {AuthAPIKeysSlotHash, 1},
		"AuthAPIKeysSlotStrategy":                   {AuthAPIKeysSlotStrategy, 2},
		"AuthAPIKeysSlotKeys":                       {AuthAPIKeysSlotKeys, 3},
		"AuthAPIKeysSlotRoles":                      {AuthAPIKeysSlotRoles, 4},
		"AuthJoseJWKURL":                            {AuthJoseJWKURL, 0},
		"AuthJoseJWKLocalPath":                      {AuthJoseJWKLocalPath, 1},
		"AuthJoseDisableJWKSecurity":                {AuthJoseDisableJWKSecurity, 2},
		"AuthJoseSecretURL":                         {AuthJoseSecretURL, 3},
		"AuthJoseSlotAlg":                           {AuthJoseSlotAlg, 1},
		"AuthValidatorCache":                        {AuthValidatorCache, 4},
		"AuthValidatorOperationDebug":               {AuthValidatorOperationDebug, 5},
		"AuthValidatorRolesKeyIsNested":             {AuthValidatorRolesKeyIsNested, 6},
		"AuthValidatorPropagateClaimsPreserveArray": {AuthValidatorPropagateClaimsPreserveArray, 7},
		"AuthValidatorIssuer":                       {AuthValidatorIssuer, 8},
		"AuthValidatorAudience":                     {AuthValidatorAudience, 9},
		"AuthValidatorCookieKey":                    {AuthValidatorCookieKey, 10},
		"AuthValidatorSlotCacheDuration":            {AuthValidatorSlotCacheDuration, 2},
		"AuthValidatorSlotKeyIdentifyStrategy":      {AuthValidatorSlotKeyIdentifyStrategy, 3},
		"AuthValidatorSlotScopesMatcher":            {AuthValidatorSlotScopesMatcher, 4},
		"AuthValidatorSlotRoles":                    {AuthValidatorSlotRoles, 5},
		"AuthValidatorSlotScopes":                   {AuthValidatorSlotScopes, 6},
		"AuthValidatorSlotPropagateClaims":          {AuthValidatorSlotPropagateClaims, 7},
		"AuthSignerFull":                            {AuthSignerFull, 4},
		"AuthSignerSlotKeysToSign":                  {AuthSignerSlotKeysToSign, 2},
		"AuthGCPCredentialsFile":                    {AuthGCPCredentialsFile, 0},
		"AuthGCPCredentialsJSON":                    {AuthGCPCredentialsJSON, 1},
		"AuthGCPCustomClaims":                       {AuthGCPCustomClaims, 2},
		"AuthAWSSigV4AssumeRoleARN":                 {AuthAWSSigV4AssumeRoleARN, 0},
		"AuthAWSSigV4Debug":                         {AuthAWSSigV4Debug, 1},
		"AuthClientCredentialsEndpointParams":       {AuthClientCredentialsEndpointParams, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if tc[0] != tc[1] {
				t.Errorf("have %d, the decoder reads %d", tc[0], tc[1])
			}
		})
	}

	for name, tc := range map[string]struct {
		have, want []string
	}{
		"AuthAPIKeysHashes":                  {AuthAPIKeysHashes, []string{"plain", "fnv128", "sha256", "sha1"}},
		"AuthAPIKeysStrategies":              {AuthAPIKeysStrategies, []string{"header", "query_string"}},
		"AuthValidatorKeyIdentifyStrategies": {AuthValidatorKeyIdentifyStrategies, []string{"kid", "x5t", "x5t#S256", "kid_x5t"}},
		"AuthValidatorScopesMatchers":        {AuthValidatorScopesMatchers, []string{"any", "all"}},
		"AuthJoseAlgs": {AuthJoseAlgs, []string{
			"EdDSA", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if len(tc.have) < len(tc.want) || !reflect.DeepEqual(tc.have[:len(tc.want)], tc.want) {
				t.Errorf("have %v: only append to %v", tc.have, tc.want)
			}
		})
	}
}

func TestParseLLM_alibabaWithOpenAIFormat(t *testing.T) {
	got := parseLLM(map[string]interface{}{
		"alibaba": map[string]interface{}{"v1": map[string]interface{}{}},
		"format":  "openai",
	})
	want := []int{addBit(0, 5), 0, 0, 1, addBit(0, AiLLMFormatOpenAI)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("have %v, want %v", got, want)
	}
}

// TestProxyBits_unique guards against two proxy settings sharing a bit, which
// git doesn't flag when two branches append to the list at the same time.
func TestProxyBits_unique(t *testing.T) {
	seen := map[int]string{}
	for name, bit := range map[string]int{
		"sequential":                   ProxySequential,
		"flatmap_filter":               1,
		"shadow":                       2,
		"combiner":                     3,
		"static":                       4,
		"fallback":                     ProxyFallback,
		"decompress_gzip":              ProxyDecompressGzip,
		"max_payload":                  ProxyMaxPayload,
		"sequential_propagated_params": ProxySequentialPropagatedParams,
		"force_sandboxed_request":      ProxyForceSandboxedRequest,
	} {
		if other, ok := seen[bit]; ok {
			t.Errorf("%s and %s share bit %d", name, other, bit)
		}
		seen[bit] = name
	}
}

func Test_parseWorkflow(t *testing.T) {
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(`{
		"backend": [
			{"group": "g"},
			{"extra_config": {"workflow": {"endpoint": "/nested"}}},
			{"extra_config": {"workflow": {"backend": [{"allow": "not a list"}]}}}
		],
		"extra_config": {"proxy": {"sequential": true}}
	}`), &cfg); err != nil {
		t.Fatal(err)
	}

	w := parseWorkflow(cfg, 3)
	if w == nil {
		t.Fatal("workflow not parsed")
	}
	if want := []int{3, 3}; !reflect.DeepEqual(w.Details, want) {
		t.Errorf("workflow details: have %v, want %v", w.Details, want)
	}
	if p := w.Components[proxy.Namespace]; len(p) == 0 || !hasBit(p[0], ProxySequential) {
		t.Errorf("workflow proxy component: have %v, want the sequential bit", p)
	}
	if len(w.Backends) != 3 {
		t.Fatalf("have %d backends, want 3", len(w.Backends))
	}
	if b := w.Backends[0]; !hasBit(b.Details[0], BackendGroup) {
		t.Errorf("backend details: have %b, want the group bit", b.Details[0])
	}
	nested := w.Backends[1].Workflow
	if nested == nil {
		t.Fatal("nested workflow not parsed")
	}
	if want := []int{0, 4}; !reflect.DeepEqual(nested.Details, want) {
		t.Errorf("nested workflow details: have %v, want %v", nested.Details, want)
	}
	// the nested workflow that can't be decoded is dropped, its backend stays
	if broken := w.Backends[2].Workflow; broken != nil {
		t.Errorf("broken nested workflow parsed: %+v", broken)
	}
}

func Test_parseWorkflow_invalid(t *testing.T) {
	for name, raw := range map[string]string{
		"backend not an object": `{"backend": [{}, "not an object"]}`,
		"key of a wrong type":   `{"backend": [{}, {"group": "g", "allow": "not a list"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var cfg map[string]interface{}
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				t.Fatal(err)
			}
			if w := parseWorkflow(cfg, 1); w != nil {
				t.Errorf("have %+v, want nil", w)
			}
		})
	}
}

func Test_countMCPToolWorkflows(t *testing.T) {
	var tools []interface{}
	if err := json.Unmarshal([]byte(`[
		"not an object",
		{"name": "without-workflow"},
		{"name": "flat", "workflow": {"backend": [{}, {}]}},
		{"name": "nested", "workflow": {"backend": [{"extra_config": {"workflow": {"backend": [{}]}}}]}},
		{"name": "ai", "workflow": {"backend": [{"extra_config": {"ai/llm": {}}}, {"extra_config": {"qos/http-cache": {}}}]}},
		{"name": "broken", "workflow": {"backend": [{}, {"allow": "not a list"}]}}
	]`), &tools); err != nil {
		t.Fatal(err)
	}

	// the backend holding the nested workflow and the ai/llm one are not
	// counted as non-AI backends
	workflows, backends, nonAI := countMCPToolWorkflows(tools)
	if workflows != 3 || backends != 6 || nonAI != 4 {
		t.Errorf("have %d workflows, %d backends and %d non-AI backends, want 3, 6 and 4", workflows, backends, nonAI)
	}
}

// aiClassificationBits masks the EndpointFlag* bits of the AI classification,
// for the tests that leave the other bits to Test_endpointFlags_loopholes.
var aiClassificationBits = addBit(0, EndpointFlagAI) | addBit(0, EndpointFlagAIOnEndpoint) |
	addBit(0, EndpointFlagAIOnBackend) | addBit(0, EndpointFlagAIInWorkflow)

func Test_endpointFlags_aiClassification(t *testing.T) {
	ai := map[string]interface{}{}
	workflow := func(backendExtras ...map[string]interface{}) map[string]interface{} {
		backends := make([]interface{}, len(backendExtras))
		for i, extra := range backendExtras {
			backends[i] = map[string]interface{}{"url_pattern": "/foo", "extra_config": extra}
		}
		return map[string]interface{}{"endpoint": "/wf", "backend": backends}
	}
	onEndpoint := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIOnEndpoint)
	onBackend := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIOnBackend)
	inWorkflow := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIInWorkflow)

	for _, tc := range []struct {
		name     string
		extra    config.ExtraConfig
		backends []config.ExtraConfig
		want     int
	}{
		{name: "no extra_config", backends: []config.ExtraConfig{nil}},
		{name: "no backends", extra: config.ExtraConfig{"qos/ratelimit/router": ai}},
		{
			name:     "no ai namespace",
			extra:    config.ExtraConfig{"qos/ratelimit/router": ai, "auth/validator": ai},
			backends: []config.ExtraConfig{{"qos/http-cache": ai, "backend/http/client": ai}},
		},
		{name: "on the endpoint", extra: config.ExtraConfig{"ai/mcp": ai}, want: onEndpoint},
		{name: "unknown ai namespace", extra: config.ExtraConfig{"ai/future-thing": ai}, want: onEndpoint},
		{name: "empty ai name", extra: config.ExtraConfig{"ai/": ai}, want: onEndpoint},
		{name: "ai value that is not an object", extra: config.ExtraConfig{"ai/governance": true}, want: onEndpoint},
		{
			name:     "on the second backend",
			backends: []config.ExtraConfig{{"qos/http-cache": ai}, {"ai/llm": ai}},
			want:     onBackend,
		},
		{
			name:     "in a workflow",
			backends: []config.ExtraConfig{{"workflow": workflow(map[string]interface{}{"ai/llm": ai})}},
			want:     inWorkflow,
		},
		{
			name: "in a workflow two levels deep",
			backends: []config.ExtraConfig{{"workflow": workflow(map[string]interface{}{
				"workflow": workflow(map[string]interface{}{"qos/http-cache": ai}, map[string]interface{}{"ai/router": ai}),
			})}},
			want: inWorkflow,
		},
		{
			name:     "everywhere",
			extra:    config.ExtraConfig{"ai/semantic-cache": ai},
			backends: []config.ExtraConfig{{"ai/prompt-guard": ai, "workflow": workflow(map[string]interface{}{"ai/llm": ai})}},
			want:     onEndpoint | onBackend | inWorkflow,
		},
		{
			name:     "workflow without ai",
			backends: []config.ExtraConfig{{"workflow": workflow(map[string]interface{}{"qos/http-cache": ai})}},
		},
		{
			name: "similar names",
			// the leading space in " ai/llm" is deliberate: it must not match
			extra: config.ExtraConfig{"AI/llm": ai, "ai": ai, "aix/llm": ai, "x-ai/llm": ai, "openai/llm": ai, " ai/llm": ai}, // skipcq: GO-W4003
		},
		{
			name: "ai in the workflow's own extra_config or fields",
			backends: []config.ExtraConfig{{"workflow": map[string]interface{}{
				"endpoint":     "/wf",
				"ai/llm":       ai,
				"extra_config": map[string]interface{}{"ai/llm": ai},
				"backend":      []interface{}{map[string]interface{}{"ai/llm": ai}},
			}}},
		},
		{name: "workflow is not an object", backends: []config.ExtraConfig{{"workflow": "ai/llm"}}},
		{
			name:     "workflow backend is not a list",
			backends: []config.ExtraConfig{{"workflow": map[string]interface{}{"backend": map[string]interface{}{"extra_config": map[string]interface{}{"ai/llm": ai}}}}},
		},
		{
			name: "malformed workflow backends are skipped",
			backends: []config.ExtraConfig{{"workflow": map[string]interface{}{"backend": []interface{}{
				"ai/llm",
				nil,
				map[string]interface{}{"extra_config": []interface{}{"ai/llm"}},
				map[string]interface{}{"extra_config": map[string]interface{}{"ai/llm": ai}},
			}}}},
			want: inWorkflow,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &config.EndpointConfig{Endpoint: "/foo", ExtraConfig: tc.extra}
			for _, extra := range tc.backends {
				e.Backend = append(e.Backend, &config.Backend{URLPattern: "/foo", ExtraConfig: extra})
			}
			if got, _ := endpointFlags(e); got&aiClassificationBits != tc.want {
				t.Errorf("have %b, want %b", got&aiClassificationBits, tc.want)
			}
		})
	}
}

func TestParse_v3AIClassification(t *testing.T) {
	cfg, err := parseV3Fixture("./tests/v3-ai-classification.json")
	if err != nil {
		t.Fatal(err)
	}
	onEndpoint := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIOnEndpoint)
	onBackend := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIOnBackend)
	inWorkflow := addBit(addBit(0, EndpointFlagAI), EndpointFlagAIInWorkflow)
	want := map[string]int{
		"/ai/on-endpoint":        onEndpoint,
		"/ai/governance-only":    onEndpoint,
		"/ai/on-backend":         onBackend,
		"/ai/in-nested-workflow": inWorkflow,
		"/ai/everywhere":         onEndpoint | onBackend | inWorkflow,
		"/normal":                0,
	}

	s := Parse(&cfg)
	if len(s.Endpoints) != len(want) {
		t.Fatalf("have %d endpoints, want %d", len(s.Endpoints), len(want))
	}
	for i, e := range cfg.Endpoints {
		w, ok := want[e.Endpoint]
		if !ok {
			t.Errorf("unexpected endpoint %s", e.Endpoint)
			continue
		}
		if got := s.Endpoints[i].Details[EndpointSlotFlags] & aiClassificationBits; got != w {
			t.Errorf("%s: have flags %b, want %b", e.Endpoint, got, w)
		}
	}
}

// flagBits returns the bitset with the bits received set.
func flagBits(bits ...int) int {
	res := 0
	for _, b := range bits {
		res = addBit(res, b)
	}
	return res
}

func Test_endpointFlags_loopholes(t *testing.T) {
	obj := map[string]interface{}{}
	lua := func(script string) map[string]interface{} {
		return map[string]interface{}{"pre": "local x = 1", "post": script}
	}
	workflow := func(extra map[string]interface{}, backends ...interface{}) map[string]interface{} {
		return map[string]interface{}{"endpoint": "/wf", "backend": backends, "extra_config": extra}
	}
	backend := func(extra map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"url_pattern": "/foo", "extra_config": extra}
	}
	call := "local r = http_response.new('http://example.com', 'GET')"
	cheapOnEndpoint := flagBits(EndpointFlagAI, EndpointFlagAIOnEndpoint, EndpointFlagAICheapOnly)

	for _, tc := range []struct {
		name      string
		extra     config.ExtraConfig
		backends  []config.ExtraConfig
		wantFlags int
		wantNonAI int
	}{
		{name: "no backends"},
		{name: "plain backends", backends: []config.ExtraConfig{nil, {"qos/http-cache": obj}}, wantNonAI: 2},
		{
			name:      "llm on a backend",
			backends:  []config.ExtraConfig{{"ai/llm": obj}, nil},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend),
			wantNonAI: 1,
		},
		{
			name:      "holding backends are not counted",
			backends:  []config.ExtraConfig{{"workflow": workflow(nil, backend(nil), backend(map[string]interface{}{"workflow": workflow(nil, backend(nil))}))}},
			wantNonAI: 2,
		},
		{
			name:      "a workflow that is not an object is not a workflow",
			backends:  []config.ExtraConfig{{"workflow": "/wf"}},
			wantNonAI: 1,
		},
		{
			name: "malformed workflow backends",
			backends: []config.ExtraConfig{{"workflow": workflow(nil,
				"not an object",
				nil,
				map[string]interface{}{"url_pattern": "/foo", "extra_config": "not an object"},
			)}},
			wantNonAI: 1,
		},
		{name: "workflow without a backend list", backends: []config.ExtraConfig{{"workflow": map[string]interface{}{"backend": "/foo"}}}},

		{name: "cheap: semantic-cache on the endpoint", extra: config.ExtraConfig{"ai/semantic-cache": obj}, wantFlags: cheapOnEndpoint},
		{name: "cheap: governance on the endpoint", extra: config.ExtraConfig{"ai/governance": obj}, wantFlags: cheapOnEndpoint},
		{
			name:      "cheap: prompt-guard on a dummy backend",
			backends:  []config.ExtraConfig{{"ai/prompt-guard": obj}, nil},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend, EndpointFlagAICheapOnly),
			wantNonAI: 1,
		},
		{name: "not cheap: mcp on the endpoint", extra: config.ExtraConfig{"ai/mcp": obj}, wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnEndpoint)},
		{
			name:      "not cheap: router in a nested workflow",
			extra:     config.ExtraConfig{"ai/semantic-cache": obj},
			backends:  []config.ExtraConfig{{"workflow": workflow(nil, backend(map[string]interface{}{"workflow": workflow(nil, backend(map[string]interface{}{"ai/router": obj}))}))}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnEndpoint, EndpointFlagAIInWorkflow),
		},
		{name: "cheap: ai/llm on the endpoint is not a backend", extra: config.ExtraConfig{"ai/llm": obj}, wantFlags: cheapOnEndpoint},

		{
			name:      "conditional between an AI and a normal backend",
			backends:  []config.ExtraConfig{{"ai/llm": obj, "backend/conditional": obj}, {"backend/conditional": obj}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend, EndpointFlagConditionalMixed),
			wantNonAI: 1,
		},
		{
			name:      "conditional in a workflow",
			backends:  []config.ExtraConfig{{"ai/llm": obj}, {"workflow": workflow(nil, backend(map[string]interface{}{"backend/conditional": obj}))}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend, EndpointFlagConditionalMixed),
			wantNonAI: 1,
		},
		{
			name:      "conditional between AI backends",
			backends:  []config.ExtraConfig{{"ai/llm": obj, "backend/conditional": obj}, {"ai/router": obj, "backend/conditional": obj}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend),
		},
		{
			name:      "conditional between normal backends of an AI endpoint",
			extra:     config.ExtraConfig{"ai/mcp": obj},
			backends:  []config.ExtraConfig{{"backend/conditional": obj}, {"backend/conditional": obj}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnEndpoint),
			wantNonAI: 2,
		},
		{
			name:      "mixed backends without conditional",
			backends:  []config.ExtraConfig{{"ai/llm": obj}, nil},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend),
			wantNonAI: 1,
		},

		{name: "lua-endpoint on the endpoint", extra: config.ExtraConfig{"modifier/lua-endpoint": lua(call)}, wantFlags: flagBits(EndpointFlagLuaHTTPResponse)},
		{
			name:      "lua-proxy pre on the endpoint",
			extra:     config.ExtraConfig{"modifier/lua-proxy": map[string]interface{}{"pre": call}},
			wantFlags: flagBits(EndpointFlagLuaHTTPResponse),
		},
		{
			name:      "lua-backend on a backend",
			backends:  []config.ExtraConfig{{"modifier/lua-backend": lua(call)}},
			wantFlags: flagBits(EndpointFlagLuaHTTPResponse),
			wantNonAI: 1,
		},
		{
			name:      "lua-proxy on a nested workflow",
			backends:  []config.ExtraConfig{{"workflow": workflow(nil, backend(map[string]interface{}{"workflow": workflow(map[string]interface{}{"modifier/lua-proxy": lua(call)})}))}},
			wantFlags: flagBits(EndpointFlagLuaHTTPResponse),
		},
		{
			name:      "lua-backend on a workflow backend",
			backends:  []config.ExtraConfig{{"workflow": workflow(nil, backend(map[string]interface{}{"modifier/lua-backend": lua(call)}))}},
			wantFlags: flagBits(EndpointFlagLuaHTTPResponse),
			wantNonAI: 1,
		},
		{
			name: "lua without http_response, or out of its scope",
			extra: config.ExtraConfig{
				"modifier/lua-endpoint": lua("print('http_request')"),
				"modifier/lua-backend":  lua(call),
				"modifier/lua-proxy":    map[string]interface{}{"pre": 1, "sources": []interface{}{"http_response.lua"}},
			},
			backends: []config.ExtraConfig{
				{"modifier/lua-proxy": lua(call), "modifier/lua-endpoint": lua(call)},
				{"modifier/lua-backend": call},
			},
			wantNonAI: 2,
		},

		{
			name:      "http-client plugin on a backend",
			backends:  []config.ExtraConfig{{PluginClientNamespace: obj}},
			wantFlags: flagBits(EndpointFlagHTTPClientPlugin),
			wantNonAI: 1,
		},
		{
			name:      "http-client plugin in a workflow",
			backends:  []config.ExtraConfig{{"ai/llm": obj}, {"workflow": workflow(nil, backend(map[string]interface{}{PluginClientNamespace: obj}))}},
			wantFlags: flagBits(EndpointFlagAI, EndpointFlagAIOnBackend, EndpointFlagHTTPClientPlugin),
			wantNonAI: 1,
		},
		{name: "http-client plugin on the endpoint is not a backend", extra: config.ExtraConfig{PluginClientNamespace: obj}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &config.EndpointConfig{Endpoint: "/foo", ExtraConfig: tc.extra}
			for _, extra := range tc.backends {
				e.Backend = append(e.Backend, &config.Backend{URLPattern: "/foo", ExtraConfig: extra})
			}
			flags, nonAI := endpointFlags(e)
			if flags != tc.wantFlags {
				t.Errorf("flags: have %b, want %b", flags, tc.wantFlags)
			}
			if nonAI != tc.wantNonAI {
				t.Errorf("non-AI backends: have %d, want %d", nonAI, tc.wantNonAI)
			}
		})
	}
}

// TestParse_v3AILoopholes checks the EndpointSlotFlags and
// EndpointSlotNonAIBackends slots of each endpoint of
// tests/v3-ai-loopholes.json: one per signal and an AI endpoint without any.
func TestParse_v3AILoopholes(t *testing.T) {
	cfg, err := parseV3Fixture("./tests/v3-ai-loopholes.json")
	if err != nil {
		t.Fatal(err)
	}
	onBackend := flagBits(EndpointFlagAI, EndpointFlagAIOnBackend)
	want := map[string][2]int{
		"/ai/clean":                    {onBackend | flagBits(EndpointFlagAIOnEndpoint), 0},
		"/loophole/non-ai-backends":    {onBackend, 2},
		"/loophole/cheap-ai":           {onBackend | flagBits(EndpointFlagAIOnEndpoint, EndpointFlagAICheapOnly), 0},
		"/loophole/conditional":        {onBackend | flagBits(EndpointFlagConditionalMixed), 1},
		"/loophole/lua":                {flagBits(EndpointFlagAI, EndpointFlagAIInWorkflow, EndpointFlagLuaHTTPResponse), 0},
		"/loophole/http-client-plugin": {onBackend | flagBits(EndpointFlagHTTPClientPlugin), 0},
	}

	s := Parse(&cfg)
	if len(s.Endpoints) != len(want) {
		t.Fatalf("have %d endpoints, want %d", len(s.Endpoints), len(want))
	}
	for i, e := range cfg.Endpoints {
		w, ok := want[e.Endpoint]
		if !ok {
			t.Errorf("unexpected endpoint %s", e.Endpoint)
			continue
		}
		d := s.Endpoints[i].Details
		if len(d) != EndpointSlotNonAIBackends+1 {
			t.Errorf("%s: have %d details, want %d", e.Endpoint, len(d), EndpointSlotNonAIBackends+1)
			continue
		}
		if d[EndpointSlotFlags] != w[0] {
			t.Errorf("%s: have flags %b, want %b", e.Endpoint, d[EndpointSlotFlags], w[0])
		}
		if d[EndpointSlotNonAIBackends] != w[1] {
			t.Errorf("%s: have %d non-AI backends, want %d", e.Endpoint, d[EndpointSlotNonAIBackends], w[1])
		}
	}
}

func Test_parseComponents_pluginLists(t *testing.T) {
	plugins := map[string]interface{}{
		"plugins": []interface{}{
			map[string]interface{}{"name": "ip-filter", "on_load_error": "exit"},
			map[string]interface{}{"name": "custom", "on_load_error": "unknown"},
			map[string]interface{}{"on_load_error": "passthrough"},
			map[string]interface{}{"name": "", "on_load_error": "reject"},
			"not an object",
		},
	}
	c := parseComponents(config.ExtraConfig{
		PluginHandlerNamespace:    plugins,
		PluginModifierNamespace:   plugins,
		PluginMiddlewareNamespace: plugins,
	})

	exit := addBit(0, PluginOnLoadErrorExit)
	for ns, want := range map[string][]int{
		PluginHandlerNamespace:    {addBit(addBit(0, PluginCustom), PluginServerIPFilter), 2, 1, exit},
		PluginModifierNamespace:   {addBit(addBit(0, PluginCustom), PluginModifierIPFilter), 2, 1, exit},
		PluginMiddlewareNamespace: {addBit(0, PluginCustom), 2, 2, exit},
	} {
		if have := c[ns]; !reflect.DeepEqual(have, want) {
			t.Errorf("%s: have %v, want %v", ns, have, want)
		}
	}
}

func Test_parseComponents_pluginListsWithoutPlugins(t *testing.T) {
	for name, v := range map[string]interface{}{
		"v2 name list": map[string]interface{}{"name": []interface{}{"wildcard"}},
		"v2 name":      map[string]interface{}{"name": "wildcard"},
		"non object":   true,
	} {
		c := parseComponents(config.ExtraConfig{PluginHandlerNamespace: v, PluginModifierNamespace: v})
		for _, ns := range []string{PluginHandlerNamespace, PluginModifierNamespace} {
			if have, ok := c[ns]; !ok || len(have) != 0 {
				t.Errorf("%s with a %s: have %v (present: %v), want []", ns, name, have, ok)
			}
		}
	}
}

func Test_parseComponents_pluginService(t *testing.T) {
	for v, want := range map[interface{}]int{
		"exit":        addBit(0, PluginOnLoadErrorExit),
		"reject":      addBit(0, PluginOnLoadErrorReject),
		"passthrough": addBit(0, PluginOnLoadErrorPassthrough),
		"unknown":     0,
		nil:           0,
	} {
		cfg := map[string]interface{}{"folder": "./plugins/", "pattern": ".so"}
		if v != nil {
			cfg["on_load_default_error"] = v
		}
		c := parseComponents(config.ExtraConfig{PluginServiceNamespace: cfg})
		if have := c[PluginServiceNamespace]; !reflect.DeepEqual(have, []int{want}) {
			t.Errorf("on_load_default_error %v: have %v, want [%d]", v, have, want)
		}
	}

	c := parseComponents(config.ExtraConfig{PluginServiceNamespace: true})
	if have, ok := c[PluginServiceNamespace]; !ok || len(have) != 0 {
		t.Errorf("non object: have %v (present: %v), want []", have, ok)
	}
}

func Test_parseComponents_pluginClient(t *testing.T) {
	c := parseComponents(config.ExtraConfig{PluginClientNamespace: map[string]interface{}{
		"name":          "no-redirect",
		"on_load_error": "reject",
	}})
	want := []int{0, addBit(0, PluginOnLoadErrorReject), addBit(0, PluginCustom)}
	if have := c[PluginClientNamespace]; !reflect.DeepEqual(have, want) {
		t.Errorf("removed built-in: have %v, want %v", have, want)
	}

	for name, bit := range map[string]int{
		"http-logger": PluginClientHTTPLogger,
		"wildcard":    PluginClientWildcard,
		"my-plugin":   PluginCustom,
	} {
		c = parseComponents(config.ExtraConfig{PluginClientNamespace: map[string]interface{}{"name": name}})
		want := []int{0, 0, addBit(0, bit)}
		if have := c[PluginClientNamespace]; !reflect.DeepEqual(have, want) {
			t.Errorf("%s: have %v, want %v", name, have, want)
		}
	}

	c = parseComponents(config.ExtraConfig{PluginClientNamespace: map[string]interface{}{}})
	if have, ok := c[PluginClientNamespace]; ok {
		t.Errorf("without a name: have %v, want no component", have)
	}
}

// TestPluginBits_retired guards against a built-in plugin taking the bit of a
// plugin KrakenD 3.0 removed, which payloads from older gateways still carry,
// or, in plugin/http-client, a bit with the number of a v2 id.
func TestPluginBits_retired(t *testing.T) {
	for ns, tc := range map[string]struct {
		builtins map[string]int
		retired  []int
	}{
		PluginHandlerNamespace:  {serverPlugins, []int{PluginCustom, 1, 2, 4, 6}},
		PluginModifierNamespace: {modifierPlugins, []int{PluginCustom, 1, 2}},
		PluginClientNamespace:   {clientPlugins, []int{PluginCustom, 1, 3, 4}},
	} {
		for name, bit := range tc.builtins {
			for _, r := range tc.retired {
				if bit == r {
					t.Errorf("%s: %s uses the reserved bit %d", ns, name, bit)
				}
			}
		}
	}
}
