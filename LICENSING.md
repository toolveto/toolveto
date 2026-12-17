# ToolVeto Monorepo Component Licensing Matrix

This repository uses the standard SPDX **MIT License** at the root ([`LICENSE`](./LICENSE)) for its open-source CLI and deterministic check engine, with explicit package-level licensing boundaries for optional runtime proxy packages:

| Package / Path | SPDX License | License File | Runtime Dependency Boundary |
| :--- | :--- | :--- | :--- |
| `@toolveto/core` (`packages/core`) | `MIT` | [`packages/core/LICENSE`](./packages/core/LICENSE) | 100% MIT / permissive runtime dependencies |
| `toolveto` (`packages/cli`) | `MIT` | [`packages/cli/LICENSE`](./packages/cli/LICENSE) | 100% MIT runtime dependencies (`@toolveto/core`, `commander`); `@toolveto/shield` and `toolveto-gateway` are optional `peerDependencies` loaded lazily only for runtime proxy commands |
| Benchmarks (`benchmarks/`) | `MIT` | [`LICENSE`](./LICENSE) | Permissive |
| `@toolveto/shield` (`packages/shield`) | `BUSL-1.1` (converts to `Apache-2.0` after 4 years) | [`packages/shield/LICENSE`](./packages/shield/LICENSE) | Optional runtime peer plugin (explicit user opt-in) |
| `toolveto-gateway` (`packages/gateway`) | `BUSL-1.1` (converts to `Apache-2.0` after 4 years) | [`packages/gateway/LICENSE`](./packages/gateway/LICENSE) | Optional runtime peer plugin (explicit user opt-in) |
| Published Corpus | `CC-BY-4.0` | — | Attribution required |
