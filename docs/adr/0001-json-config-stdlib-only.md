# ADR 0001: JSON configuration with the standard library

Status: accepted, 2026-12-10 (P1)

## Context
Config holds security settings: trusted proxies, which subjects a source may prove,
the ladder. YAML and TOML need a third-party parser; every dependency is supply-chain
risk and needs the owner's approval.

## Decision
Config is JSON, decoded with `encoding/json` and `DisallowUnknownFields`. Secrets are
never inline: they are `{"env": ...}` or `{"file": ...}` references. Validation runs
at start and the process refuses to start on any error.

## Consequences
- No comments in config files; `docs/config.example.json` documents fields instead.
- A typo such as `"enforcment"` is an error, not a silently ignored key.
