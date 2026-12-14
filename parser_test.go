package audit

import (
	"testing"

	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/encoding"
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
		"error_body":                        true,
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

	if len(result.Details) != 1 {
		t.Errorf("unexpected number of details. have: %d, want: 1", len(result.Details))
		return
	}

	if result.Details[0] != 8124 {
		t.Errorf("unexpected service details. have: %d, want: 4028", result.Details[0])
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
