# krakend-audit

The rule engine behind the `krakend audit` command. It inspects a KrakenD configuration and returns security recommendations classified by severity (inspired by the [CIS Benchmarks](https://www.cisecurity.org/communities/benchmarks)), plus statistics about the features the configuration uses.

- **Command:** [`krakend audit`](https://www.krakend.io/docs/configuration/audit/) in KrakenD Community Edition and Enterprise
- **Go module:** `github.com/krakend/krakend-audit/v2`

> [!NOTE]
> **Using KrakenD?** You don't need this repository. The audit is a command of the KrakenD binary, and there is nothing to add to your configuration. Run it against your config file:
>
> ```bash
> krakend audit -c krakend.json
> ```
>
> Filter by severity with `-s`, skip rules with `-i` or `--ignore-file`, and change the output format with `-f`. See the [documentation](https://www.krakend.io/docs/configuration/audit/) for every flag and the list of rules.

## For Go developers

This library parses a KrakenD configuration and evaluates the audit rules. [krakend-cobra](https://github.com/krakend/krakend-cobra) wires it into the `krakend audit` command. To use it in your own tooling:

```bash
go get github.com/krakend/krakend-audit/v2
```

## Contributing

Bug reports, false positives and proposals for new rules are welcome as issues or pull requests in this repository. For questions about using KrakenD, see the [documentation](https://www.krakend.io/docs/) or open an issue in [KrakenD CE](https://github.com/krakend/krakend-ce/issues).

## License

Apache 2.0. See [LICENSE](LICENSE).
