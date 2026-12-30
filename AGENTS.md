# AGENTS.md

nftzones compiles zone-keyed Nix configs into vanilla nftables rulesets.
Start with `README.md`, the glossary in `GLOSSARY.md`, and the reference
docs under `docs/`.

## Required checks

The development shell, loaded by `nix develop` or by direnv through
`.envrc`, supplies Nix, nix-unit, the formatters, the linters, and
`nft`.

```sh
nix fmt                     # fix a failing `treefmt` check
nix-unit --flake .#tests.systems.x86_64-linux.unit.internal.compile  # one unit suite
nix-unit --flake .#tests.systems.x86_64-linux.unit.internal.compile --attr testCompileFullCtx  # one test
nix flake check -L          # every check with the locked nixpkgs; needs KVM
nix build -L .#checks.x86_64-linux.vm-<name>  # one VM test; needs KVM
```

CI calls the shared
[project policy](https://github.com/petohorvath/nixos-project-policy)
from `.github/workflows/check.yml`; `docs/testing.md` describes the
test tiers, the VM tests, and the nixpkgs revisions CI runs against.
To run the policy checks locally:

```sh
nix run github:petohorvath/nixos-project-policy/v0.6 -- check .
nix run github:petohorvath/nixos-project-policy/v0.6 -- test . --nixpkgs locked
nix run github:petohorvath/nixos-project-policy/v0.6 -- test . --nixpkgs locked --vm
```

`test` also accepts `--nixpkgs stable` and `--nixpkgs unstable`. With
`--vm` it builds only the VM tests, and skips them on a host without
KVM.

## Agent skills

Shared agent workflow conventions live in `../meta/docs/agents/` in the
devnix-labs workspace (`issue-tracker.md`, `triage-labels.md`,
`domain.md`). Repository-specific settings:

- **Issue tracker**: GitHub Issues for `petohorvath/nixos-nftzones`;
  PRs as a request surface: no.
- **Triage labels**: the five default triage roles (`needs-triage`,
  `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`).
- **Domain docs**: single-context layout with root `GLOSSARY.md` and
  `docs/adr/`.
