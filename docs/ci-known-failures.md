# Known CI failures (lab environment)

| test | reason | tracked in |
|------|--------|------------|
| `cargo test -p nfqws2-panel dnsserver` | Needs real NFQUEUE/iptables and network namespace | — |

> Run filter: `cargo test -p nfqws2-panel dnsserver`
> Failure counts: unknown (environment-dependent)