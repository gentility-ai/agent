# Gentility AI Agent - Development Guide

Internal build and release notes for the Gentility AI Agent.

## Tooling

- [Crystal](https://crystal-lang.org/install/) >= 1.0.0
- [Just](https://github.com/casey/just)
- [nfpm](https://nfpm.goreleaser.com/) for DEB/RPM packaging

## Environment Setup

Create a `.env` file only for the workflows you actually use:

```bash
# Optional: package signing / DigitalOcean Spaces publishing
GPG_KEY_ID="your-gpg-key-id"
DO_ACCESS_KEY="your-access-key"
DO_SECRET_KEY="your-secret-key"
```

## Quick Start

```bash
just install-deps
just build-dev
just test
just run-dev
just info
```

## Versioning

`VERSION` is the release source of truth.

```bash
just version
just version-bump patch
just version-bump minor
just version-bump major
```

For tagged releases:

```bash
just release
```

If you want to handle tagging manually after bumping:

```bash
just release-commit
```

GitHub Actions in `.github/workflows/build.yml` builds the published release artifacts on pushes, PRs, and tags.

## Build Targets

```bash
# Native development build
just build-dev

# Native release build for the current platform
just build

# macOS binaries
just build-macos
just build-local-arm64
just build-local-x86_64
```

Local build targets are for development and manual verification. Release artifacts are produced in CI.

## Package Repository

CI publishes the `.deb`s when a `v*` tag is pushed. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Troubleshooting

### Build Issues

- Ensure dependencies are installed: `just install-deps`
- Verify signing keys: `gpg --list-secret-keys`

## License

MIT License - see `LICENSE`.
