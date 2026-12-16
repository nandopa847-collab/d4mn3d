# Legacy profile compatibility table

This package is a vendored snapshot of the profile definitions from
[`github.com/bogdanfinn/tls-client`](https://github.com/bogdanfinn/tls-client)
v1.18.1 (BSD-3-Clause, see `LICENSE`), kept only so older profile names such as
`chrome_103` or `safari_ios_18_5` keep resolving after tlsforge stopped
importing the `tls-client` module.

New and actively maintained browser fingerprints live in `core/catalog.go` and
take precedence over this table.  Do not add new profiles here.
