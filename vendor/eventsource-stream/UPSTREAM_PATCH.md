# eventsource-stream 0.2.3

The optional ACP HTTP client needs the [parser fix](https://github.com/BrianHung/eventsource-stream/commit/665393df292ced43b7932b67d54c79a68bebe301)
for RUSTSEC-2026-0733. The library sources, manifest and README are from
that exact revision. The repository-root commit is recorded locally in
`.cargo_vcs_info.json`. Examples, integration tests and CI are omitted.
Upstream offers MIT or Apache-2.0. This copy includes the Apache-2.0
license text. Remove the patch once the SDK resolves a fixed registry release.
