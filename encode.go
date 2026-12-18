package audit

import (
	"bytes"
	"compress/gzip"
	"encoding/gob"
	"io"

	bf "github.com/krakend/bloomfilter/v3/krakend"
	botdetector "github.com/krakend/krakend-botdetector/v3/krakend"
	gelf "github.com/krakend/krakend-gelf/v3"
	gologging "github.com/krakend/krakend-gologging/v3"
	httpcache "github.com/krakend/krakend-httpcache/v3"
	httpsecure "github.com/krakend/krakend-httpsecure/v3"
	jose "github.com/krakend/krakend-jose/v3"
	logstash "github.com/krakend/krakend-logstash/v3"
	luaproxy "github.com/krakend/krakend-lua/v3/proxy"
	luarouter "github.com/krakend/krakend-lua/v3/router"
	ratelimitProxy "github.com/krakend/krakend-ratelimit/v4/proxy"
	ratelimit "github.com/krakend/krakend-ratelimit/v4/router"
	"github.com/luraproject/lura/v3/proxy"
	router "github.com/luraproject/lura/v3/router/gin"
)

// Marshal returns the encoded and compressed representation of the Service
func Marshal(s *Service) ([]byte, error) {
	content := applyAlias(s.Clone())

	buff := bytes.Buffer{}
	gzipWriter, _ := gzip.NewWriterLevel(&buff, gzip.BestCompression)
	enc := gob.NewEncoder(gzipWriter)
	if err := enc.Encode(content); err != nil {
		return buff.Bytes(), err
	}
	if err := gzipWriter.Close(); err != nil && err != io.ErrClosedPipe {
		return buff.Bytes(), err
	}
	return buff.Bytes(), nil
}

// Unmarshal decompresses and decodes the received bits into a Service
func Unmarshal(b []byte, s *Service) error {
	zr, err := gzip.NewReader(bytes.NewBuffer(b))
	if err != nil {
		return err
	}

	dec := gob.NewDecoder(zr)
	if err := dec.Decode(s); err != nil {
		return err
	}
	s.normalize()
	return nil
}

// componentAlias shortens the namespaces in the encoded payload. The decoder
// side uses the same map for payloads of every released version, so entries
// are append-only: never change, remove or reuse an alias.
var componentAlias = map[string]string{
	"github_com/devopsfaith/krakend/transport/http/server/handler":  "a",
	"github.com/devopsfaith/krakend/transport/http/client/executor": "b",
	"github.com/devopsfaith/krakend/proxy/plugin":                   "c",
	PluginHandlerNamespace:                      "aa",
	PluginClientNamespace:                       "ba",
	PluginModifierNamespace:                     "ca",
	proxy.Namespace:                             "d",
	router.Namespace:                            "e",
	bf.Namespace:                                "f",
	botdetector.Namespace:                       "g",
	"github_com/devopsfaith/krakend-opencensus": "h",
	ratelimit.Namespace:                         "i",
	ratelimitProxy.Namespace:                    "j",
	"telemetry/newrelic":                        "k",
	"telemetry/ganalytics":                      "l",
	"telemetry/instana":                         "m",
	jose.ValidatorNamespace:                     "n",
	jose.SignerNamespace:                        "o",
	"auth/api-keys":                             "p",
	httpsecure.Namespace:                        "q",
	gologging.Namespace:                         "r",
	gelf.Namespace:                              "s",
	logstash.Namespace:                          "t",
	"backend/grpc":                              "u",
	"auth/basic":                                "v",
	"server/virtualhost":                        "w",
	"server/static-filesystem":                  "x",
	"backend/static-filesystem":                 "y",
	"backend/http/client":                       "z",
	"telemetry/moesif":                          "0",
	"telemetry/opentelemetry":                   "1",
	"grpc":                                      "2",
	"modifier/response-body-generator":          "3",
	"validation/response-json-schema":           "4",
	"websocket":                                 "5",
	"modifier/response-headers":                 "6",
	luaproxy.ProxyNamespace:                     "7",
	luaproxy.BackendNamespace:                   "8",
	luarouter.Namespace:                         "9",
	httpcache.Namespace:                         "10",
	"ai/llm":                                    "11",
	"ai/mcp":                                    "12",
	// extra_config namespaces of the v3.1 schema
	"ai/classifiers":                        "13",
	"ai/prompt-guard":                       "14",
	"ai/providers":                          "15",
	"ai/router":                             "16",
	"ai/semantic-cache":                     "17",
	"async/amqp":                            "18",
	"async/kafka":                           "19",
	"async/mem":                             "20",
	"auth/aws-sigv4":                        "21",
	"auth/client-credentials":               "22",
	"auth/gcp":                              "23",
	"auth/ntlm":                             "24",
	"backend/amqp/consumer":                 "25",
	"backend/amqp/producer":                 "26",
	"backend/conditional":                   "27",
	"backend/graphql":                       "28",
	"backend/http":                          "29",
	"backend/lambda":                        "30",
	"backend/pubsub/publisher":              "31",
	"backend/pubsub/publisher/kafka":        "32",
	"backend/pubsub/subscriber":             "33",
	"backend/pubsub/subscriber/kafka":       "34",
	"backend/soap":                          "35",
	"documentation/openapi":                 "36",
	"documentation/postman":                 "37",
	"governance/event-recorders":            "38",
	"governance/processors":                 "39",
	"governance/quota":                      "40",
	"modifier/body-generator":               "41",
	"modifier/jmespath":                     "42",
	"modifier/martian":                      "43",
	"modifier/request-body-extractor":       "44",
	"modifier/request-body-extractor/early": "45",
	"modifier/request-body-generator":       "46",
	"modifier/response-body":                "47",
	PluginServiceNamespace:                  "48",
	"plugin/middleware":                     "49",
	"qos/circuit-breaker":                   "50",
	"qos/circuit-breaker/http":              "51",
	"qos/ratelimit/router/redis":            "52",
	"qos/ratelimit/service":                 "53",
	"qos/ratelimit/service/redis":           "54",
	"qos/ratelimit/tiered":                  "55",
	"redis":                                 "56",
	"security/cors":                         "57",
	"security/policies":                     "58",
	"telemetry/opentelemetry-security":      "59",
	"validation/cel":                        "60",
	"validation/json-schema":                "61",
	"workflow":                              "62",
	"ai/governance":                         "63",
}

func applyAlias(s Service) Service {
	aliasComponents(s.Components)
	for _, a := range s.Agents {
		aliasComponents(a.Components)
		aliasBackends(a.Backends)
	}
	for _, e := range s.Endpoints {
		aliasComponents(e.Components)
		aliasBackends(e.Backends)
	}
	return s
}

// aliasBackends replaces the namespaces of the backends, and of their nested
// workflows, with their aliases.
func aliasBackends(bs []Backend) {
	for _, b := range bs {
		aliasComponents(b.Components)
		if b.Workflow != nil {
			aliasComponents(b.Workflow.Components)
			aliasBackends(b.Workflow.Backends)
		}
	}
}

// aliasComponents replaces the namespaces in c with their aliases.
func aliasComponents(c Component) {
	for k, v := range c {
		if alias, ok := componentAlias[k]; ok {
			c[alias] = v
			delete(c, k)
		}
	}
}

func (s *Service) normalize() { // skipcq: GO-W1029
	if s == nil {
		return
	}

	alias := map[string]string{}
	for k, v := range componentAlias {
		alias[v] = k
	}

	if s.Endpoints == nil {
		s.Endpoints = []Endpoint{}
	}
	if s.Agents == nil {
		s.Agents = []Agent{}
	}
	s.Components = normalizeComponents(s.Components, alias)

	// range by index: the nil checks must update the slice elements, not
	// copies of them
	for i := range s.Endpoints {
		normalizeEndpoint(&s.Endpoints[i], alias)
	}
	for i := range s.Agents {
		a := &s.Agents[i]
		if a.Backends == nil {
			a.Backends = []Backend{}
		}
		a.Components = normalizeComponents(a.Components, alias)
		normalizeBackends(a.Backends, alias)
	}
}

// normalizeEndpoint normalizes an endpoint or a workflow.
func normalizeEndpoint(e *Endpoint, alias map[string]string) {
	if e.Backends == nil {
		e.Backends = []Backend{}
	}
	e.Components = normalizeComponents(e.Components, alias)
	normalizeBackends(e.Backends, alias)
}

// normalizeBackends normalizes the backends and their nested workflows. A nil
// Workflow, which every payload of older versions has, stays nil.
func normalizeBackends(bs []Backend, alias map[string]string) {
	for i := range bs {
		b := &bs[i]
		b.Components = normalizeComponents(b.Components, alias)
		if b.Workflow != nil {
			normalizeEndpoint(b.Workflow, alias)
		}
	}
}

// normalizeComponents returns c, or an empty Component when it is nil, with
// nil values replaced by empty slices and the aliases by their namespaces.
func normalizeComponents(c Component, alias map[string]string) Component {
	if c == nil {
		return Component{}
	}
	for k, v := range c {
		if v == nil {
			c[k] = []int{}
		}
		if name, ok := alias[k]; ok {
			c[name] = c[k]
			delete(c, k)
		}
	}
	return c
}
