# Payload compatibility

Gateways older than KrakenD 3 still send audit payloads built by old releases of this library, and `krakend-usage-api` decodes them with the current `Unmarshal`. This folder keeps one payload from every release that changed the payload layout or the alias table, and a golden of what the current code decodes from it. `TestUnmarshal_compat` (`compat_test.go`) checks, for every `<tag>.bin`, that:

- `Unmarshal` returns no error and doesn't panic,
- no component key is left as a bare alias code (a code that `componentAlias` no longer knows),
- the JSON of the decoded `Service` is byte for byte `<tag>.json`.

## The rule

Every change must keep `TestUnmarshal_compat` green. Never edit or regenerate a `.bin`: it is what those gateways send. A golden change is a breaking change unless the PR explains why it isn't. The planned `normalize()` fix that fills nil `Backends` and `Components` should leave these goldens as they are, since none of these payloads decodes with a `null` in them. When a change is justified, rewrite the goldens with:

```bash
go test -run TestUnmarshal_compat -update .
```

and review the diff of every `.json` in the PR.

`krakend-usage-api` copies this folder into its own tests, so keep the file names stable.

## Payloads

| Payload | Shipped in KrakenD CE | What changed in the payload |
| --- | --- | --- |
| `v0.0.1` | 2.2.x | First release. Endpoint `Details` has 4 slots. `"i"` is the juju router rate limit. |
| `v0.0.2` | 2.3.x | Endpoint slot 4 (wildcards), service echo bit, router `use_h2c` bit, `auth/basic` as `[1]`. |
| `v0.0.3` | 2.4.0 to 2.5.0 | `"i"` moves from the juju rate limit to `krakend-ratelimit/v3/router`. Decodes the same as `v0.0.2`. |
| `v0.0.4` | 2.5.1 | Endpoint slot 5 (unsafe methods), service `use_h2c` bit, aliases `"u"` to `"z"` and `"0"`, `backend/http/client`, `telemetry/moesif`. `auth/basic` back to presence only. |
| `v0.0.6` | not in CE | `telemetry/opentelemetry`, `grpc`, aliases `"1"` to `"3"`. |
| `v0.0.7` | 2.7.0 to 2.9.3 | Service TLS `public_key`/`private_key` bit. |
| `v0.2.0` | not in CE | Aliases `"4"` to `"10"`, `validation/response-json-schema`, `modifier/response-values`, `modifier/response-headers`, `websocket`, Lua, `qos/http-cache`. |
| `v0.2.1` | 2.9.4 | `modifier/response-values` renamed to `modifier/response-body`. |
| `v0.4.0` | not in CE | `ai/llm` with 3 slots, sent with its full name (no alias yet). |
| `v0.5.0` | 2.12.x | `ai/llm` gets alias `"11"` and slot 3 (versions bitset). |
| `v0.6.0` | not in CE | `ai/mcp`, alias `"12"`. |
| `v0.7.0` | 2.13.0 | `auth/revoker` slot 2 (`revoke_server_ping_url`). |
| `v0.9.4` | not in CE | Last v0 release. Same payload as `v0.7.0`, and as `v0.8.0` to `v0.9.3` (2.13.1 to 2.13.11). |
| `v2.0.0` | 3.0.x | Built on lura v3. Opencensus no longer parsed; `"a"`, `"b"`, `"c"` and `"h"` now decode as the legacy `devopsfaith` and opencensus namespaces, and the v3 plugin namespaces get `"aa"`, `"ba"` and `"ca"`. |
| `v2.0.1` | not in CE yet | Same payload as `v2.0.0`. |

Tags left out because their payload is identical to the previous one (checked by generating and decoding them): `v0.0.5` (same as `v0.0.4`), `v0.1.0` (same as `v0.0.7`), `v0.2.2` and `v0.3.0` (same as `v0.2.1`), `v0.8.0` to `v0.9.3` (same as `v0.7.0` and `v0.9.4`). The "Shipped in KrakenD CE" column comes from the `krakend-audit` requirement in each `krakend-ce` `go.mod`.

## How old payloads decode

- Before v2.0.0, lura v2 and its components used the legacy namespaces (`github_com/devopsfaith/...`, `github.com/devopsfaith/...`), and KrakenD CE 2.x renamed the short names of the config back to them before calling `Parse`. So a v0 payload carries legacy names: aliased ones decode to the current name of that alias (for example `"e"` becomes `router`, `"f"` becomes `auth/revoker`), and the others stay as they were sent (for example `github.com/devopsfaith/krakend-lua/proxy` before `v0.2.0`). `"a"`, `"b"`, `"c"` and `"h"` decode to the legacy namespaces those versions used, which is what they meant then. `krakend-usage-api` maps the legacy names to the current ones.
- `v0.0.1` and `v0.0.2` shipped in KrakenD CE 2.2 and 2.3. Their `"i"` is the juju router rate limit, which KrakenD configured with `qos/ratelimit/router`, and `"j"` is the juju proxy rate limit (`qos/ratelimit/proxy`). The current table decodes them as `qos/ratelimit/router` and `qos/ratelimit/proxy`, with the same bit layout (`v0.0.3` only changed the library behind the same config key), so the decoder needs no special case for them.
- KrakenD CE 2.4.0 (and only that release) still mapped `qos/ratelimit/*` to the juju namespaces while `v0.0.3` already looked for the v3 ones, so its payloads carry `github.com/devopsfaith/krakend-ratelimit/juju/router` and `.../juju/proxy` as plain keys with no data. They decode as those keys. The committed `v0.0.3` payload uses the mapping of CE 2.4.1 to 2.5.0.
- The `v2.0.x` payloads come from the same config parsed with lura v3. KrakenD 3 reads the plugin settings from `extra_config`, so the top-level `plugin` of this v2 config sets no service bit there.

## Regenerating a payload

Only add payloads for new releases; don't regenerate the committed ones (gob and gzip output changes between runs, so the bytes would change even if the content doesn't). The generator runs in a throwaway Go module pinned to the tag and to the lura version it requires, so this module's `go.mod` is untouched:

```bash
testdata/compat/gen/gen.sh <tag>   # writes testdata/compat/<tag>.bin
go test -run TestUnmarshal_compat -update .
```

`gen.sh` picks the module path (`github.com/krakendio/krakend-audit` up to `v0.2.x`, `github.com/krakend/krakend-audit` for later v0 tags, `github.com/krakend/krakend-audit/v2` for v2), renders `gen/main_lura2.go.tmpl` or `gen/main_lura3.go.tmpl`, and parses `config.json`. The lura v2 generator applies the KrakenD CE 2.x namespace table before `Parse`, as the gateway did, and adds the juju rate limit entries for `v0.0.1` and `v0.0.2`.
