# Gentility AI Agent - Deployment Guide

Releases are cut with `just release`. Everything after that happens in CI.

## How a release reaches users

1. `just release` bumps the version, commits, tags and pushes.
2. `.github/workflows/build.yml` builds the Linux (amd64, arm64) and macOS (arm64) artifacts and creates the GitHub release.
3. The same job publishes both `.deb`s to [Paclite](https://paclite.dev/jtippett/agent), which signs the repository and serves it at `https://packages.gentility.ai`.

There is no manual publish step. If the release job fails, re-run its failed jobs from the Actions page.

Paclite redirects package downloads to Cloudflare R2, so a machine with restricted outgoing traffic must allow both `packages.gentility.ai` and `f0b1a6eeefd1ff3b7bccc4742bab0063.r2.cloudflarestorage.com`.

The Homebrew formula in [`gentility-ai/homebrew-agent`](https://github.com/gentility-ai/homebrew-agent) is updated by hand after a release.

## The old package server

Until 2026-12-23 the repository was built with aptly and served from our own server. That server still runs as a fallback, but nothing points at it. Its files (`ansible/`, `configs/aptly*.conf` and the `repo-*` recipes) stay in this repo until it is retired. `just publish`, `just deploy-packages` and `just setup-server` stop with an explanation.

## GitHub Releases

The repository already has a build workflow in `.github/workflows/build.yml`. On pushes, PRs, and tags it builds:

- Linux AMD64 artifacts
- Linux ARM64 artifacts
- macOS ARM64 artifacts

For the local tagged release path:

```bash
just release
```

That workflow bumps the version, commits, creates the tag, and pushes it. GitHub Actions then builds and publishes the release artifacts for that tag.

## User Installation

### Debian / Ubuntu

```bash
sudo mkdir -p /etc/apt/keyrings
curl -s https://packages.gentility.ai/gentility-packages.gpg | sudo tee /etc/apt/keyrings/gentility-packages.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/gentility-packages.asc] https://packages.gentility.ai/debian/ stable main" | sudo tee /etc/apt/sources.list.d/gentility.list
sudo apt update
sudo apt install gentility-agent
```

### macOS

```bash
brew tap gentility-ai/agent
brew install gentility-agent
```

## Troubleshooting

```bash
# What the repository offers now
curl -s https://packages.gentility.ai/debian/dists/stable/main/binary-amd64/Packages | grep ^Version
```

If a new version is missing, look at the "Publish .deb packages to Paclite" step of the tag's workflow run. It needs the `PACLITE_TOKEN` Actions secret.
