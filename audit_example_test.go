package audit

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/luraproject/lura/v3/config"
)

func ExampleAudit() {
	cfg, err := config.NewParser().Parse("./tests/example1.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	cfg.Normalize()

	exclude := []string{"1.1.1", "1.1.2", "7.2.4"}
	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium}

	result, err := Audit(&cfg, exclude, levels)
	if err != nil {
		fmt.Println(err)
		return
	}

	for i, r := range result.Recommendations {
		fmt.Printf("%02d: %s %s  \t%s\n", i, r.Rule, r.Severity, r.Message)
	}

	// output:
	// 00: 2.1.3 CRITICAL  	TLS is configured but its disable flag prevents from using it.
	// 01: 2.1.7 HIGH  	Enable HTTP security header checks (security/http).
	// 02: 2.1.8 HIGH  	Avoid clear text communication (h2c).
	// 03: 2.2.1 MEDIUM  	Hide the version banner in runtime.
	// 04: 2.2.2 HIGH  	Enable CORS.
	// 05: 2.2.3 HIGH  	Avoid passing all input headers to the backend.
	// 06: 2.2.4 HIGH  	Avoid passing all input query strings to the backend.
	// 07: 2.3.1 MEDIUM  	Limit the amount of cacheable content.
	// 08: 3.1.3 HIGH  	Protect your backends with a circuit breaker.
	// 09: 3.3.2 MEDIUM  	Set timeouts to below 5 seconds for improved performance.
	// 10: 3.3.3 HIGH  	Set timeouts to below 30 seconds for improved performance.
	// 11: 3.3.4 CRITICAL  	Set timeouts to below 1 minute for improved performance.
	// 12: 4.1.2 MEDIUM  	Give your configuration a name for easy identification in metric tracking.
	// 13: 4.1.3 HIGH  	Avoid duplicating telemetry options to prevent system overload.
	// 14: 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
	// 15: 5.1.5 MEDIUM  	Declare explicit endpoints instead of using /__catchall.
	// 16: 5.1.6 MEDIUM  	Avoid using multiple write methods in endpoint definitions.
	// 17: 5.1.7 MEDIUM  	Avoid using sequential proxy.
	// 18: 7.1.1 HIGH  	Avoid using deprecated plugin wildcard. Please visit https://www.krakend.io/docs/enterprise/endpoints/wildcard/#upgrading-from-the-old-wildcard-plugin-before-v23 to upgrade to the new Wildcard.
	// 19: 7.3.1 MEDIUM  	Avoid using 'private_key' and 'public_key' and use the 'keys' array.
}

func ExampleAudit_cb() {
	cfg, err := config.NewParser().Parse("./tests/example-cb.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	cfg.Normalize()

	exclude := []string{"1.1.1", "1.1.2", "7.2.4"}
	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium}

	result, err := Audit(&cfg, exclude, levels)
	if err != nil {
		fmt.Println(err)
		return
	}

	for i, r := range result.Recommendations {
		fmt.Printf("%02d: %s %s  \t%s\n", i, r.Rule, r.Severity, r.Message)
	}

	// output:
	// 00: 1.2.1 HIGH  	Prioritize using JWT for endpoint authorization to ensure security.
	// 01: 2.1.2 HIGH  	Enable TLS or use a terminator in front of KrakenD.
	// 02: 2.1.7 HIGH  	Enable HTTP security header checks (security/http).
	// 03: 2.2.1 MEDIUM  	Hide the version banner in runtime.
	// 04: 2.2.2 HIGH  	Enable CORS.
	// 05: 3.1.2 HIGH  	Implement a rate-limiting strategy and avoid having an All-You-Can-Eat API.
	// 06: 4.1.1 MEDIUM  	Implement a telemetry system for collecting metrics for monitoring and troubleshooting.
	// 07: 4.2.1 MEDIUM  	Implement a telemetry system for tracing for monitoring and troubleshooting.
	// 08: 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
}

// ExampleAudit_v3 lists every recommendation for tests/v3-base.json today.
func ExampleAudit_v3() {
	cfg, err := parseV3Fixture("./tests/v3-base.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}

	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}

	result, err := Audit(&cfg, nil, levels)
	if err != nil {
		fmt.Println(err)
		return
	}

	for i, r := range result.Recommendations {
		fmt.Printf("%02d: %s %s  \t%s\n", i, r.Rule, r.Severity, r.Message)
	}

	// output:
	// 00: 1.2.1 HIGH  	Prioritize using JWT for endpoint authorization to ensure security.
	// 01: 2.1.7 HIGH  	Enable HTTP security header checks (security/http).
	// 02: 2.1.8 HIGH  	Avoid clear text communication (h2c).
	// 03: 2.2.2 HIGH  	Enable CORS.
	// 04: 2.2.3 HIGH  	Avoid passing all input headers to the backend.
	// 05: 2.3.1 MEDIUM  	Limit the amount of cacheable content.
	// 06: 3.1.3 HIGH  	Protect your backends with a circuit breaker.
	// 07: 3.3.1 LOW  	Set timeouts to below 3 seconds for improved performance.
	// 08: 3.3.2 MEDIUM  	Set timeouts to below 5 seconds for improved performance.
	// 09: 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
	// 10: 5.1.2 LOW  	Disable the /__debug/ endpoint for added security.
	// 11: 5.1.3 LOW  	Disable the /__echo/ endpoint for added security.
	// 12: 5.1.7 MEDIUM  	Avoid using sequential proxy.
}

// ExampleAudit_removedTelemetry shows the telemetry recommendations for a
// config that only declares components removed in v3: the gateway ignores
// them, so it has neither metrics nor traces.
func ExampleAudit_removedTelemetry() {
	var extra config.ExtraConfig
	if err := json.Unmarshal([]byte(`{
		"telemetry/metrics": {"listen_address": ":8090"},
		"telemetry/ganalytics": {"track_id": "UA-12345678-9"},
		"telemetry/instana": {}
	}`), &extra); err != nil {
		fmt.Println(err)
		return
	}
	cfg := config.ServiceConfig{ExtraConfig: extra}
	cfg.Normalize()

	levels := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}

	result, err := Audit(&cfg, nil, levels)
	if err != nil {
		fmt.Println(err)
		return
	}

	for _, r := range result.Recommendations {
		if strings.HasPrefix(r.Rule, "4.") || strings.HasPrefix(r.Rule, "7.") {
			fmt.Printf("%s %s  \t%s\n", r.Rule, r.Severity, r.Message)
		}
	}

	// output:
	// 4.1.1 MEDIUM  	Implement a telemetry system for collecting metrics for monitoring and troubleshooting.
	// 4.2.1 MEDIUM  	Implement a telemetry system for tracing for monitoring and troubleshooting.
	// 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
	// 7.2.1 HIGH  	Remove the telemetry/ganalytics component: it was removed in KrakenD v3 and its configuration is ignored. Please visit https://www.krakend.io/docs/telemetry/opentelemetry/ to upgrade to OpenTelemetry.
	// 7.2.2 HIGH  	Remove the telemetry/instana component: it was removed in KrakenD v3 and its configuration is ignored. Please visit https://www.krakend.io/docs/telemetry/opentelemetry/ to upgrade to OpenTelemetry.
	// 7.2.5 HIGH  	Remove the telemetry/metrics component: it was removed in KrakenD v3.1 and its configuration is ignored. Please visit https://www.krakend.io/docs/telemetry/opentelemetry/ to upgrade to OpenTelemetry.
}
