# Before you continue

Thank you for contributing to AsterACME.

**Required reading:** Before writing or changing code, follow the organization's [agent-guidelines](https://github.com/AsterCommunity/agent-guidelines) (`engineering-standards.md` first, along with the applicable rules). Pull requests that do not follow those requirements are not eligible to merge.

## Project status

AsterACME is a pre-release project (`0.1.0-alpha`). Rust APIs, CLI behavior and local file formats may still change between releases. Maintainers review pull requests on a best-effort basis with uneven availability; there is no guaranteed response or merge time.

## What helps a pull request land

- Open an issue first for anything larger than a small bug fix so the approach can be agreed before you invest in it.
- Keep the change focused, target `main`, and use conventional commits.
- Build and test with the Rust toolchain pinned in `rust-toolchain.toml`, then run the checks listed in [CONTRIBUTING.md](https://github.com/AsterCommunity/AsterACME/blob/main/CONTRIBUTING.md).
- For protocol work, follow RFC 8555 and the repository's [RFC reference](https://github.com/AsterCommunity/AsterACME/blob/main/developer-docs/rfc-reference.md). Offline tests and live DNS/public-CA acceptance are separate, so state what you tested and what you could not.
- Do not include account keys, certificate private keys, DNS provider credentials or other secrets in commits, logs or test fixtures.
- Report security issues privately as described in [SECURITY.md](https://github.com/AsterCommunity/AsterACME/blob/main/SECURITY.md), never in a public pull request.

AI-assisted work is allowed under the [AI-assistance policy](https://github.com/AsterCommunity/AsterACME/blob/main/.github/ai-policy.md), but you remain accountable for understanding and verifying every change. Commits must not carry AI attribution (`Co-Authored-By` naming an AI tool, `Generated with`, or bot emoji); the automation will request changes until they are removed.
