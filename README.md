# SigmaOS-login

Login/session component for SigmaOS — **currently a scaffold**.

- **Category:** System
- **Language:** Rust
- **Maturity:** placeholder — see `STATUS.md`

## Current state

The crate contains only a minimal `S` lifecycle struct (`start`/`stop`
with already-running/not-running guards) and tests. The `main` binary
prints `SigmaOS v0.1.0` and exits — there is no display-manager
integration, greeter, PAM/session handling, or lock screen yet.

Planned scope (per fleet direction): greetd/SDDM-class greeter
integration, session selection, and unlock/lock screen — to be built on
the live-session work in `SigmaOS-live-environment` and the desktop
session components.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Part of the SigmaOS multi-repository component ecosystem.

## What's next

- Implement the declared `[contract] provides` surface with real, tested code — no placeholders (see AGENTS.md).
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
