package audit

import (
	"crypto/rand"
	"fmt"
	"reflect"
	"testing"
	"time"

	bf "github.com/krakend/bloomfilter/v3/krakend"
	botdetector "github.com/krakend/krakend-botdetector/v3/krakend"
	ratelimit "github.com/krakend/krakend-ratelimit/v4/router"
	"github.com/luraproject/lura/v3/config"
	"github.com/luraproject/lura/v3/proxy"
	router "github.com/luraproject/lura/v3/router/gin"
)

func intn(k int) int {
	n, err := rand.Read(nil)
	if err != nil {
		return time.Now().Nanosecond() % k
	}
	return n % k
}

func TestMarshal(t *testing.T) {
	result := Parse(generateCfg())

	b, err := Marshal(&result)
	if err != nil {
		t.Error(err)
	}
	fmt.Println("Compressed (best):", len(b))

	var out Service
	if err := Unmarshal(b, &out); err != nil {
		t.Error(err)
	}

	if !reflect.DeepEqual(result, out) {
		t.Error("sent and received are different")
	}
}

func TestUnmarshal_emptyEndpointsAndAgents(t *testing.T) {
	in := Service{
		Details:   []int{0},
		Endpoints: []Endpoint{{Details: []int{0}}},
		Agents:    []Agent{{Details: []int{0}}},
	}
	b, err := Marshal(&in)
	if err != nil {
		t.Fatal(err)
	}

	var out Service
	if err := Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}

	if e := out.Endpoints[0]; e.Backends == nil || e.Components == nil {
		t.Errorf("endpoint not normalized: %+v", e)
	}
	if a := out.Agents[0]; a.Backends == nil || a.Components == nil {
		t.Errorf("agent not normalized: %+v", a)
	}
}

// Marshal clones the components, so a nil backend Components can't survive a
// round trip; call normalize directly to cover the backend loops.
func TestNormalize_backendComponents(t *testing.T) {
	s := Service{
		Endpoints: []Endpoint{{Backends: []Backend{{Details: []int{0}}}}},
		Agents:    []Agent{{Backends: []Backend{{Details: []int{0}}}}},
	}
	s.normalize()

	if b := s.Endpoints[0].Backends[0]; b.Components == nil {
		t.Errorf("endpoint backend not normalized: %+v", b)
	}
	if b := s.Agents[0].Backends[0]; b.Components == nil {
		t.Errorf("agent backend not normalized: %+v", b)
	}
}

func generateCfg() *config.ServiceConfig {
	cfg := &config.ServiceConfig{
		SequentialStart: true,
		Endpoints:       []*config.EndpointConfig{},
		ExtraConfig: config.ExtraConfig{
			PluginHandlerNamespace: map[string]interface{}{},
			router.Namespace:       map[string]interface{}{},
			bf.Namespace:           map[string]interface{}{},
			botdetector.Namespace:  map[string]interface{}{},
			ratelimit.Namespace:    map[string]interface{}{},
			PluginServiceNamespace: map[string]interface{}{
				"folder": ".",
			},
		},
		AsyncAgents: []*config.AsyncAgent{
			{
				Name:       "first",
				Encoding:   "json",
				Consumer:   config.Consumer{},
				Connection: config.Connection{},
				ExtraConfig: config.ExtraConfig{
					"component3":        true,
					ratelimit.Namespace: map[string]interface{}{},
				},
				Backend: []*config.Backend{
					{
						URLPattern: "/foo",
						Group:      "bar",
						AllowList:  []string{"foo", "bar"},
						Mapping:    map[string]string{"foo": "foobar"},
						Encoding:   "json",
						ExtraConfig: config.ExtraConfig{
							"component4":        true,
							"component5":        true,
							ratelimit.Namespace: map[string]interface{}{},
						},
					},
				},
			},
		},
		TLS: &config.TLS{
			PublicKey:  "./cert.pub",
			PrivateKey: "./cert.key",
		},
	}

	for i := 0; i < 1000; i++ {
		var endpoints []*config.EndpointConfig

		for k := 0; k < 1+intn(3); k++ {
			e := &config.EndpointConfig{
				Endpoint:       fmt.Sprintf("/foo/%3d", intn(100)),
				OutputEncoding: "json",
				Backend:        []*config.Backend{},
				ExtraConfig: config.ExtraConfig{
					fmt.Sprintf("component%3d", intn(100)): true,
					fmt.Sprintf("component%3d", intn(100)): true,
					PluginModifierNamespace:                map[string]interface{}{},
					proxy.Namespace:                        map[string]interface{}{},
				},
			}
			for j := 0; j < 1+intn(5); j++ {
				e.Backend = append(e.Backend, &config.Backend{
					URLPattern: fmt.Sprintf("/foo/%3d", intn(100)),
					Group:      fmt.Sprintf("group-%3d", j),
					AllowList:  []string{"foo", "bar"},
					Mapping:    map[string]string{"foo": "foobar"},
					Encoding:   "json",
					ExtraConfig: config.ExtraConfig{
						fmt.Sprintf("component%3d", intn(100)): true,
						fmt.Sprintf("component%3d", intn(100)): true,
						PluginClientNamespace:                  map[string]interface{}{},
					},
				})
			}
			endpoints = append(endpoints, e)
		}
		for k := 0; k < 1+intn(3); k++ {
			e := &config.EndpointConfig{
				Endpoint:       fmt.Sprintf("/foo/%3d", intn(100)),
				OutputEncoding: "no-op",
				Backend: []*config.Backend{
					{
						URLPattern: fmt.Sprintf("/foo/%3d", intn(100)),
						Group:      "first",
						AllowList:  []string{"foo", "bar"},
						Mapping:    map[string]string{"foo": "foobar"},
						Encoding:   "no-op",
						ExtraConfig: config.ExtraConfig{
							fmt.Sprintf("component%3d", intn(100)): true,
							PluginClientNamespace:                  map[string]interface{}{},
						},
					},
				},
				ExtraConfig: config.ExtraConfig{
					fmt.Sprintf("component%3d", intn(100)): true,
					fmt.Sprintf("component%3d", intn(100)): true,
					PluginModifierNamespace:                map[string]interface{}{},
					proxy.Namespace:                        map[string]interface{}{},
				},
			}
			endpoints = append(endpoints, e)
		}

		cfg.Endpoints = append(cfg.Endpoints, endpoints...)
	}

	return cfg
}
