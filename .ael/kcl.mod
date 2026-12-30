[package]
name = "blood_auth"
edition = "v0.13.3"
version = "0.1.0"

[dependencies]
ael = { path = ".gen/ael" }
packs = { path = ".gen/packs" }

[ael]
packs = ["security"]
# Product Blood/C/TS directories stay decoupled from PR-1 verification ownership so product PRs never edit .ael/.
ignore = ["pkg/**", "ts/**"]
