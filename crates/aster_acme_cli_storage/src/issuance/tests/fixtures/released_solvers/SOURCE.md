# Released solver definitions

- `v0.1.0-alpha.2`: `de56bf80366818c22174915c0f0817301e2c6192`
- `v0.1.0-alpha.3`: `6a16aa76805663a7b84095fc75a23e5cd080fda8`
- `v0.1.0-alpha.4`: `099fce1d53104d5c72b51121bce9c69cfcb4eb9d`

Each tag's own `CertificateConfig` and `write_selection` wrote the same seven
`cert.toml` files from fixed, non-secret inputs. The 21 outputs were compared
byte for byte; only the distinct seven are stored here. These are shared v1
shapes, not a promise to support other alpha.2 or alpha.3 data.

To reproduce, use a temporary archive of each tag and a test inside
`aster_acme_cli_storage::issuance::tests`. For each file, deserialize the
TOML into that release's `CertificateConfig`, call `write_selection` on a
fresh private slot and compare its `cert.toml` to the input (LF line endings).
The sample DNS binding is synthetic; no provider or CA is contacted.
