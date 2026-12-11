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
	//     7220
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
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "modifier/lua-backend": [
	//               2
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
	//           3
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
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             64
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               3
	//             ],
	//             "plugin/http-client": [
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
	//         0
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
	//           1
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
	//         0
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
	//         1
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
	//         1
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
	//         1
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
	//         1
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
	//         0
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
	//         2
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
	//       1
	//     ],
	//     "modifier/response-headers": [
	//       15
	//     ],
	//     "plugin/http-server": [
	//       4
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
	//       1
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
	//         0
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

// ExampleParse_v3 records what Parse makes of tests/v3-base.json today. Some
// values are known to be wrong: router.error_body (bit 0) is lost, proxy
// strategy is ignored, telemetry/moesif reads 0 in every slot, and
// sequential_start is missing because lura's JSON parser does not read it.
// The stories "Update already-parsed components to v3", "Fix rules that are
// wrong on v3 configs", "Traverse workflows and agent backends" and the
// "Capture ..." stories are expected to change this output.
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
	//     3172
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
	//         0
	//       ],
	//       "b": [
	//         {
	//           "d": [
	//             1216
	//           ],
	//           "c": {
	//             "backend/http/client": [
	//               5
	//             ],
	//             "modifier/lua-backend": [
	//               2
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
	//             "qos/http-cache": [
	//               6
	//             ]
	//           }
	//         }
	//       ],
	//       "c": {
	//         "modifier/lua-proxy": [
	//           3
	//         ],
	//         "modifier/response-body": [
	//           2,
	//           1,
	//           0,
	//           1,
	//           0,
	//           0
	//         ],
	//         "proxy": [
	//           0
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
	//         0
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
	//         1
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
	//       1,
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
	//       1
	//     ],
	//     "modifier/response-headers": [
	//       3
	//     ],
	//     "router": [
	//       204828
	//     ],
	//     "security/bot-detector": [
	//       1,
	//       2,
	//       1,
	//       10000
	//     ],
	//     "telemetry/moesif": [
	//       0,
	//       0,
	//       0
	//     ],
	//     "telemetry/opentelemetry": [
	//       30,
	//       25,
	//       0,
	//       1,
	//       1
	//     ]
	//   }
	// }
}
