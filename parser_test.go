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

	if len(result.Endpoints[0].Details) != 6 {
		t.Errorf("unexpected number of endpoint details. have: %d, want: 5", len(result.Endpoints[0].Details))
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
	if v := c["auth/basic"]; len(v) != 1 || v[0] != 1<<AuthBasicConfigured {
		t.Errorf("unexpected auth/basic: %v", v)
	}

	c = parseComponents(config.ExtraConfig{"auth/basic": true})
	if v, ok := c["auth/basic"]; !ok || len(v) != 0 {
		t.Errorf("unexpected auth/basic for a non object: %v", v)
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
		{"name": "broken", "workflow": {"backend": [{}, {"allow": "not a list"}]}}
	]`), &tools); err != nil {
		t.Fatal(err)
	}

	workflows, backends := countMCPToolWorkflows(tools)
	if workflows != 2 || backends != 4 {
		t.Errorf("have %d workflows and %d backends, want 2 and 4", workflows, backends)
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
