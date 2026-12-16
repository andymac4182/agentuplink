# Local quinn-proto 0.11.19 patch

The upstream crates.io package [`quinn-proto 0.11.19`](https://crates.io/crates/quinn-proto/0.11.19)
has archive SHA-256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`8192ed399a26a6e8f0aba43d10ec8badaa5b905e`. The upstream license files are retained.

When all advertised IDs are consumed, announce each newly available
stream slot, including a single release smaller than one eighth of the
window. The application enforces a fixed cap and cannot rely on additional
requests to free more slots. Re-run the M7 stream-capacity checks when
upgrading or removing this patch.
