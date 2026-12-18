package audit

import (
	"testing"

	"github.com/luraproject/lura/v3/config"
)

func TestAudit_all(t *testing.T) {
	tc := testCase{
		expectedRecommendations: []string{
			// "1.1.1", -- the plugins have no basic auth and there is no auth/basic
			"1.1.2",
			"2.1.3",
			"2.1.7",
			"2.1.8",
			"2.1.9",
			"2.2.1",
			"2.2.2",
			"2.2.3",
			"2.2.4",
			"2.3.1",
			"3.1.1",
			// "3.1.2", -- we added service level rate limit
			"3.1.3",
			"3.3.1",
			"3.3.2",
			"3.3.3",
			"3.3.4",
			// "4.1.1", -- opentelemetry exports metrics
			"4.1.2", // -- otel has no service_name and the config no name
			"4.1.3", // -- we have prometheus and otel metrics
			// "4.2.1", -- opentelemetryis enabled for tracing
			"4.3.1",
			"5.1.1",
			"5.1.2",
			"5.1.3",
			"5.1.4",
			"5.1.5",
			"5.1.6",
			"5.1.7",
			// "5.2.2", -- we added multiple backends to the test to check for multiple unsafe methods
			"7.1.1", // deprecated wildcard plugin
			"7.3.1", // deprecated TLS private_key and public_key
		},
		levels: []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow},
	}
	testAudit(t, tc)
}

func TestAudit_exclude(t *testing.T) {
	tc := testCase{
		expectedRecommendations: []string{
			"2.1.3",
			"2.1.7",
			"2.1.8",
			"2.1.9",
			"2.2.1",
			"2.2.2",
			"2.2.3",
			"2.2.4",
			"2.3.1",
			"3.1.1",
			// "3.1.2", -- add added service level rate limit
			"3.1.3",
			"3.3.1",
			"3.3.2",
			"3.3.3",
			"3.3.4",
			// "4.1.1", -- opentelemetry exports metrics
			"4.1.2", // -- otel has no service_name and the config no name
			"4.1.3", // -- we have prometheus and otel metrics
			// "4.2.1", -- opentelemetry is enabled for tracing
			"4.3.1",
			"5.1.1",
			"5.1.2",
			"5.1.3",
			"5.1.4",
			"5.1.5",
			"5.1.6",
			"5.1.7",
			// "5.2.2", -- we added multiple backends to the test to check for multiple unsafe methods
			"7.1.1", // deprecated wildcard plugin
			"7.3.1", // deprecated TLS private_key and public_key
		},
		exclude: []string{"1.1.1", "1.1.2", "7.2.4"},
		levels:  []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow},
	}
	testAudit(t, tc)
}

func TestAudit_severity(t *testing.T) {
	tc := testCase{
		expectedRecommendations: []string{
			"2.1.3",
			"3.3.4",
		},
		levels: []string{SeverityCritical},
	}
	testAudit(t, tc)
}

type testCase struct {
	expectedRecommendations []string
	exclude                 []string
	levels                  []string
}

func testAudit(t *testing.T, tc testCase) {
	cfg, err := config.NewParser().Parse("./tests/example1.json")
	if err != nil {
		t.Error(err.Error())
	}
	cfg.Normalize()

	result, err := Audit(&cfg, tc.exclude, tc.levels)
	if err != nil {
		t.Error(err)
		return
	}

	if len(result.Recommendations) != len(tc.expectedRecommendations) {
		t.Errorf("wrong number of recommendations. have %d, expected %d", len(result.Recommendations), len(tc.expectedRecommendations))
	}
	for i, id := range tc.expectedRecommendations {
		if i >= len(result.Recommendations) {
			for j := i; j < len(tc.expectedRecommendations); j++ {
				t.Errorf("missing recomendation: %s", tc.expectedRecommendations[j])
			}
			break
		}
		if result.Recommendations[i].Rule != id {
			t.Errorf("unexpected rule %d: %s", i, result.Recommendations[i].Rule)
		}
	}
}

// TestAudit_v3Rules checks the rules that read v3-only settings: none of them
// is raised for tests/v3-rules.json and all of them are raised for
// tests/v3-rules-raised.json.
func TestAudit_v3Rules(t *testing.T) {
	rules := []string{"1.1.1", "2.1.7", "2.2.2", "3.1.1", "3.1.2", "4.1.1", "5.1.7"}
	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}

	for fixture, want := range map[string]bool{
		"./tests/v3-rules.json":        false,
		"./tests/v3-rules-raised.json": true,
	} {
		cfg, err := parseV3Fixture(fixture)
		if err != nil {
			t.Fatal(err)
		}
		result, err := Audit(&cfg, nil, levels)
		if err != nil {
			t.Fatal(err)
		}
		raised := map[string]bool{}
		for _, r := range result.Recommendations {
			raised[r.Rule] = true
		}
		for _, id := range rules {
			if raised[id] != want {
				t.Errorf("%s: rule %s raised: %v, want: %v", fixture, id, raised[id], want)
			}
		}
	}
}

// TestAudit_v3Workflows checks that the backend rules see the backends of the
// async agents and of nested workflows in tests/v3-workflows.json. Its only
// insecure, unbounded cache, circuit breaker and rate limit backends are the
// one of the agent and the one of the workflow nested two levels deep.
func TestAudit_v3Workflows(t *testing.T) {
	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}

	for _, tc := range []struct {
		name   string
		keep   func(*config.ServiceConfig)
		raised map[string]bool
	}{
		{
			name:   "all",
			keep:   func(*config.ServiceConfig) {},
			raised: map[string]bool{"2.1.9": true, "2.3.1": true, "3.1.2": false, "3.1.3": false},
		},
		{
			name:   "workflows only",
			keep:   func(cfg *config.ServiceConfig) { cfg.AsyncAgents = nil },
			raised: map[string]bool{"2.1.9": true, "2.3.1": true, "3.1.2": false, "3.1.3": false},
		},
		{
			name:   "agent only",
			keep:   func(cfg *config.ServiceConfig) { cfg.Endpoints = nil },
			raised: map[string]bool{"2.1.9": true, "2.3.1": true, "3.1.2": true, "3.1.3": true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseV3Fixture("./tests/v3-workflows.json")
			if err != nil {
				t.Fatal(err)
			}
			tc.keep(&cfg)

			result, err := Audit(&cfg, nil, levels)
			if err != nil {
				t.Fatal(err)
			}
			raised := map[string]bool{}
			for _, r := range result.Recommendations {
				raised[r.Rule] = true
			}
			for id, want := range tc.raised {
				if raised[id] != want {
					t.Errorf("rule %s raised: %v, want: %v", id, raised[id], want)
				}
			}
		})
	}
}

// TestAudit_v3Plugins checks the rules that read the plugins of
// tests/v3-plugins.json: its wildcard plugin raises 7.1.1, while basic-auth
// and redis-ratelimit, custom plugins since KrakenD 3.0, neither raise 1.1.1
// nor count as a rate limit for 3.1.2.
func TestAudit_v3Plugins(t *testing.T) {
	cfg, err := parseV3Fixture("./tests/v3-plugins.json")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Audit(&cfg, nil, []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow})
	if err != nil {
		t.Fatal(err)
	}
	raised := map[string]bool{}
	for _, r := range result.Recommendations {
		raised[r.Rule] = true
	}
	for id, want := range map[string]bool{"1.1.1": false, "3.1.2": true, "7.1.1": true} {
		if raised[id] != want {
			t.Errorf("rule %s raised: %v, want: %v", id, raised[id], want)
		}
	}
}
