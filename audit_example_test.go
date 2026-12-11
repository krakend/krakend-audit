package audit

import (
	"fmt"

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
	// 12: 4.1.1 MEDIUM  	Implement a telemetry system for collecting metrics for monitoring and troubleshooting.
	// 13: 4.1.3 HIGH  	Avoid duplicating telemetry options to prevent system overload.
	// 14: 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
	// 15: 5.1.5 MEDIUM  	Declare explicit endpoints instead of using /__catchall.
	// 16: 5.1.6 MEDIUM  	Avoid using multiple write methods in endpoint definitions.
	// 17: 5.1.7 MEDIUM  	Avoid using sequential proxy.
	// 18: 7.3.1 MEDIUM  	Avoid using 'private_key' and 'public_key' and use the 'keys' array.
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
// Some are known to be wrong on v3 configs (4.1.1 ignores OpenTelemetry
// metrics, 5.1.7 ignores proxy strategy). The stories "Fix rules that are
// wrong on v3 configs", "Update already-parsed components to v3", "Deprecation
// rules and alias table for v3" and "New audit rules from captured data" are
// expected to change this output.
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
	// 09: 4.1.1 MEDIUM  	Implement a telemetry system for collecting metrics for monitoring and troubleshooting.
	// 10: 4.3.1 MEDIUM  	Use the improved logging component for better log parsing.
	// 11: 5.1.2 LOW  	Disable the /__debug/ endpoint for added security.
	// 12: 5.1.3 LOW  	Disable the /__echo/ endpoint for added security.
}
