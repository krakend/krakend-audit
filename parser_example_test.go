package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/luraproject/lura/v3/config"
)

func ExampleParse() {
	cfg, err := config.NewParser().Parse("./tests/example1.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	cfg.Normalize()

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     7220,
	//     0,
	//     0,
	//     0,
	//     0
	//   ],
	//   "a": null,
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         140000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "modifier/lua-backend": [
	//               2,
	//               0
	//             ],
	//             "qos/http-cache": [
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "auth/validator": [],
	//         "modifier/lua-proxy": [
	//           3,
	//           0
	//         ],
	//         "modifier/response-body": [
	//           5,
	//           2,
	//           0,
	//           1,
	//           1,
	//           1
	//         ],
	//         "validation/response-json-schema": [
	//           18,
	//           1,
	//           400,
	//           1
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         1,
	//         1,
	//         10000,
	//         7,
	//         0,
	//         128,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               3,
	//               1,
	//               0
	//             ],
	//             "plugin/http-client": [
	//               0,
	//               0,
	//               1
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "websocket": [
	//           27,
	//           4096,
	//           4096,
	//           4096,
	//           3200000,
	//           0,
	//           10000,
	//           60000,
	//           54000,
	//           300000,
	//           1,
	//           3,
	//           2
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "qos/http-cache": [
	//               7
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               1,
	//               0,
	//               0,
	//               1,
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               2,
	//               1,
	//               0,
	//               1,
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               4,
	//               0,
	//               1,
	//               1,
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               8,
	//               1,
	//               1,
	//               1,
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         3,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "ai/mcp": []
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         3,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "ai/mcp": []
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         3,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "ai/mcp": []
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         1,
	//         3,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "ai/mcp": []
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         10000,
	//         8,
	//         2,
	//         0,
	//         3
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         },
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         },
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "proxy": [
	//           1
	//         ]
	//       }
	//     }
	//   ],
	//   "c": {
	//     "ai/mcp": [
	//       2,
	//       3,
	//       0,
	//       0,
	//       0,
	//       0,
	//       3,
	//       3,
	//       3
	//     ],
	//     "auth/api-keys": [],
	//     "auth/revoker": [
	//       1,
	//       2,
	//       0
	//     ],
	//     "grpc": [
	//       1
	//     ],
	//     "modifier/lua-endpoint": [
	//       1,
	//       0
	//     ],
	//     "modifier/response-headers": [
	//       15
	//     ],
	//     "plugin/http-server": [
	//       128,
	//       1,
	//       0,
	//       0
	//     ],
	//     "qos/ratelimit/service": [],
	//     "router": [
	//       262144
	//     ],
	//     "telemetry/opentelemetry": [
	//       50,
	//       100,
	//       1,
	//       2,
	//       1,
	//       0
	//     ]
	//   }
	// }
}

func ExampleParse_withRevokerServer() {
	cfg, err := config.NewParser().Parse("./tests/revoker.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}
	cfg.Normalize()

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     0,
	//     0,
	//     0,
	//     0,
	//     0
	//   ],
	//   "a": null,
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {}
	//     }
	//   ],
	//   "c": {
	//     "auth/revoker": [
	//       1,
	//       1,
	//       1
	//     ]
	//   }
	// }
}

// parseV3Fixture parses a fixture written for KrakenD 3.0. The v3.0 schema
// wants "version": 4, but the lura version pinned in go.mod may still want
// another config.ConfigVersion, so the reader rewrites it before parsing.
func parseV3Fixture(path string) (config.ServiceConfig, error) {
	readFile := func(name string) ([]byte, error) {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		want := fmt.Sprintf(`"version": %d`, config.ConfigVersion)
		return bytes.Replace(b, []byte(`"version": 4`), []byte(want), 1), nil
	}
	cfg, err := config.NewParserWithFileReader(readFile).Parse(path)
	if err != nil {
		return cfg, err
	}
	cfg.Normalize()
	return cfg, nil
}

// ExampleParse_v3 records what Parse makes of tests/v3-base.json today. One
// value is known to be wrong: sequential_start is missing because lura's JSON
// parser does not read it. The basic-auth and static-filesystem plugins are
// counted as custom ones, as KrakenD 3.0 removed those built-ins.
func ExampleParse_v3() {
	cfg, err := parseV3Fixture("./tests/v3-base.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     11365,
	//     1,
	//     5,
	//     0,
	//     4
	//   ],
	//   "a": [
	//     {
	//       "d": [
	//         2,
	//         4,
	//         10,
	//         1000
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "modifier/lua-backend": [
	//               1,
	//               1
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "async/amqp": []
	//       }
	//     }
	//   ],
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         1,
	//         1,
	//         2000,
	//         0,
	//         0,
	//         128,
	//         2
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             1216
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               5,
	//               2,
	//               0
	//             ],
	//             "modifier/lua-backend": [
	//               2,
	//               1
	//             ],
	//             "qos/http-cache": [
	//               1
	//             ]
	//           }
	//         },
	//         {
	//           "d": [
	//             5184
	//           ],
	//           "c": {
	//             "plugin/http-client": [
	//               0,
	//               0,
	//               4
	//             ],
	//             "qos/http-cache": [
	//               6
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "modifier/lua-proxy": [
	//           3,
	//           1
	//         ],
	//         "modifier/response-body": [
	//           2,
	//           1,
	//           0,
	//           1,
	//           0,
	//           0
	//         ],
	//         "plugin/req-resp-modifier": [
	//           1,
	//           1,
	//           1,
	//           0
	//         ],
	//         "proxy": [
	//           1
	//         ],
	//         "qos/ratelimit/router": [
	//           7
	//         ],
	//         "validation/response-json-schema": [
	//           35,
	//           1,
	//           502,
	//           1
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         1,
	//         3000,
	//         4,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "websocket": [
	//           24,
	//           4096,
	//           4096,
	//           512,
	//           3200000,
	//           3,
	//           10000,
	//           60000,
	//           54000,
	//           300000,
	//           1,
	//           3,
	//           1
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         3000,
	//         0,
	//         1,
	//         3,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "ai/mcp": []
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         30000,
	//         0,
	//         1,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               2,
	//               1,
	//               0,
	//               1,
	//               0
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     }
	//   ],
	//   "c": {
	//     "ai/mcp": [
	//       1,
	//       2,
	//       0,
	//       0,
	//       0,
	//       0,
	//       2,
	//       2,
	//       2
	//     ],
	//     "auth/revoker": [
	//       1,
	//       1,
	//       0
	//     ],
	//     "grpc": [
	//       1
	//     ],
	//     "modifier/lua-endpoint": [
	//       1,
	//       1
	//     ],
	//     "modifier/response-headers": [
	//       3
	//     ],
	//     "plugin": [
	//       0
	//     ],
	//     "plugin/http-server": [
	//       1,
	//       2,
	//       2,
	//       0
	//     ],
	//     "router": [
	//       204829
	//     ],
	//     "security/bot-detector": [
	//       1,
	//       2,
	//       1,
	//       10000,
	//       0
	//     ],
	//     "telemetry/moesif": [
	//       50000,
	//       100,
	//       5
	//     ],
	//     "telemetry/opentelemetry": [
	//       30,
	//       25,
	//       0,
	//       1,
	//       1,
	//       1
	//     ]
	//   }
	// }
}

// ExampleParse_v3Components records what Parse makes of
// tests/v3-components.json, which sets the v3 options that tests/v3-base.json
// leaves out.
func ExampleParse_v3Components() {
	cfg, err := parseV3Fixture("./tests/v3-components.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     96,
	//     2,
	//     4,
	//     0,
	//     0
	//   ],
	//   "a": null,
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               63,
	//               15,
	//               4
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "proxy": [
	//           960
	//         ],
	//         "qos/ratelimit/router": [
	//           18
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         1
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         }
	//       ],
	//       "c": {
	//         "websocket": [
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           0,
	//           2,
	//           2
	//         ]
	//       }
	//     },
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         2,
	//         5,
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               16,
	//               0,
	//               1,
	//               1,
	//               2
	//             ]
	//           }
	//         },
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "ai/llm": [
	//               0,
	//               0,
	//               0,
	//               0,
	//               1
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {}
	//     }
	//   ],
	//   "c": {
	//     "ai/mcp": [
	//       2,
	//       0,
	//       2,
	//       1,
	//       1,
	//       1,
	//       0,
	//       0,
	//       0
	//     ],
	//     "modifier/lua-endpoint": [
	//       29,
	//       2
	//     ],
	//     "router": [
	//       14155776
	//     ],
	//     "security/bot-detector": [
	//       0,
	//       0,
	//       0,
	//       0,
	//       1
	//     ],
	//     "telemetry/opentelemetry": [
	//       -1,
	//       -1,
	//       0,
	//       0,
	//       1,
	//       0
	//     ]
	//   }
	// }
}

// ExampleParse_v3Workflows records what Parse makes of
// tests/v3-workflows.json: an endpoint backend with a workflow nested two
// levels deep, an async agent, and an MCP tool whose workflow nests another.
func ExampleParse_v3Workflows() {
	cfg, err := parseV3Fixture("./tests/v3-workflows.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     8192,
	//     0,
	//     0,
	//     0,
	//     0
	//   ],
	//   "a": [
	//     {
	//       "d": [
	//         64,
	//         1,
	//         0,
	//         2000
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               3,
	//               1,
	//               0
	//             ],
	//             "qos/http-cache": [
	//               1
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "async/amqp": []
	//       }
	//     }
	//   ],
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         0,
	//         3
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {}
	//         },
	//         {
	//           "d": [
	//             1088
	//           ],
	//           "c": {
	//             "workflow": []
	//           },
	//           "w": {
	//             "d": [
	//               2,
	//               1
	//             ],
	//             "b": [
	//               {
	//                 "d": [
	//                   64
	//                 ],
	//                 "c": {}
	//               },
	//               {
	//                 "d": [
	//                   64
	//                 ],
	//                 "c": {
	//                   "workflow": []
	//                 },
	//                 "w": {
	//                   "d": [
	//                     1,
	//                     2
	//                   ],
	//                   "b": [
	//                     {
	//                       "d": [
	//                         64
	//                       ],
	//                       "c": {
	//                         "backend/http/client": [
	//                           3,
	//                           1,
	//                           0
	//                         ],
	//                         "qos/circuit-breaker": [],
	//                         "qos/http-cache": [
	//                           1
	//                         ],
	//                         "qos/ratelimit/proxy": []
	//                       }
	//                     }
	//                   ],
	//                   "c": {
	//                     "proxy": [
	//                       0
	//                     ]
	//                   }
	//                 }
	//               }
	//             ],
	//             "c": {}
	//           }
	//         }
	//       ],
	//       "c": {}
	//     }
	//   ],
	//   "c": {
	//     "ai/mcp": [
	//       1,
	//       1,
	//       0,
	//       0,
	//       0,
	//       0,
	//       1,
	//       2,
	//       1
	//     ]
	//   }
	// }
}

// ExampleParse_v3Plugins records what Parse makes of tests/v3-plugins.json,
// which sets every plugin namespace. The basic-auth, content-replacer and
// no-redirect plugins are counted as custom ones, as KrakenD 3.0 removed those
// built-ins.
func ExampleParse_v3Plugins() {
	cfg, err := parseV3Fixture("./tests/v3-plugins.json")
	if err != nil {
		fmt.Println(err.Error())
		return
	}

	result := Parse(&cfg)
	r, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(r))

	// output:
	// {
	//   "d": [
	//     8193,
	//     0,
	//     0,
	//     0,
	//     0
	//   ],
	//   "a": null,
	//   "e": [
	//     {
	//       "d": [
	//         2,
	//         0,
	//         0,
	//         2000,
	//         0,
	//         0,
	//         128,
	//         2
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "plugin/http-client": [
	//               0,
	//               2,
	//               1
	//             ],
	//             "plugin/middleware": [
	//               1,
	//               1,
	//               1,
	//               0
	//             ],
	//             "plugin/req-resp-modifier": [
	//               1,
	//               1,
	//               1,
	//               0
	//             ]
	//           }
	//         },
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "plugin/http-client": [
	//               0,
	//               0,
	//               1
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "plugin/middleware": [
	//           1,
	//           2,
	//           2,
	//           1
	//         ],
	//         "plugin/req-resp-modifier": [
	//           9,
	//           2,
	//           1,
	//           4
	//         ]
	//       }
	//     }
	//   ],
	//   "c": {
	//     "plugin": [
	//       2
	//     ],
	//     "plugin/http-server": [
	//       937,
	//       8,
	//       3,
	//       7
	//     ]
	//   }
	// }
}
