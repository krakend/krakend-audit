package audit

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata/compat")

// aliasCode matches the short codes Marshal writes in place of a namespace.
// No namespace is that short, so a decoded key like this one means that
// componentAlias lost an entry an older release used.
var aliasCode = regexp.MustCompile(`^[a-z0-9]{1,3}$`)

// TestUnmarshal_compat decodes the payloads that released versions of
// krakend-audit sent (see testdata/compat/README.md) and compares the result
// with the golden file of each one. A golden change is a breaking change for
// the gateways still sending those payloads.
func TestUnmarshal_compat(t *testing.T) {
	payloads, err := filepath.Glob("testdata/compat/*.bin")
	if err != nil {
		t.Fatal(err)
	}
	if len(payloads) == 0 {
		t.Fatal("no payloads in testdata/compat")
	}

	for _, payload := range payloads {
		tag := strings.TrimSuffix(filepath.Base(payload), ".bin")
		t.Run(tag, func(t *testing.T) { checkCompatPayload(t, payload) })
	}
}

// checkCompatPayload decodes one payload of testdata/compat, checks that no
// component key is left as an alias code, and compares the result with its
// golden file.
func checkCompatPayload(t *testing.T, payload string) {
	b, err := os.ReadFile(payload)
	if err != nil {
		t.Fatal(err)
	}

	var s Service
	if err := Unmarshal(b, &s); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, c := range allComponents(s) {
		for k := range c {
			if aliasCode.MatchString(k) {
				t.Errorf("component %q is still an alias code: componentAlias lost an entry", k)
			}
		}
	}

	got, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')

	golden := strings.TrimSuffix(payload, ".bin") + ".json"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		line, g, w := firstDiff(got, want)
		t.Errorf("decoded payload differs from %s at line %d:\n got: %s\nwant: %s\nA golden change breaks old gateways unless the PR explains why it doesn't (see testdata/compat/README.md); rerun with -update to rewrite it",
			golden, line, g, w)
	}
}

// allComponents returns the component maps of the service, its agents, its
// endpoints and all their backends and workflows.
func allComponents(s Service) []Component {
	components := []Component{s.Components}
	for _, a := range s.Agents {
		components = append(components, a.Components)
		components = appendBackendComponents(components, a.Backends)
	}
	for _, e := range s.Endpoints {
		components = append(components, e.Components)
		components = appendBackendComponents(components, e.Backends)
	}
	return components
}

// appendBackendComponents appends the component maps of the backends and of
// their nested workflows.
func appendBackendComponents(components []Component, bs []Backend) []Component {
	for _, b := range bs {
		components = append(components, b.Components)
		if b.Workflow != nil {
			components = append(components, b.Workflow.Components)
			components = appendBackendComponents(components, b.Workflow.Backends)
		}
	}
	return components
}

// firstDiff returns the first line (counted from 1) where got and want
// differ, and the trimmed content of that line in each.
func firstDiff(got, want []byte) (int, string, string) {
	gotLines := strings.Split(string(got), "\n")
	wantLines := strings.Split(string(want), "\n")
	i := 0
	for i < len(gotLines) && i < len(wantLines) && gotLines[i] == wantLines[i] {
		i++
	}
	var g, w string
	if i < len(gotLines) {
		g = strings.TrimSpace(gotLines[i])
	}
	if i < len(wantLines) {
		w = strings.TrimSpace(wantLines[i])
	}
	return i + 1, g, w
}
