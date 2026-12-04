# Versioning

BuildFence follows [Semantic Versioning](https://semver.org/).
We also publish floating tags for convenience.

## Tags

| Tag | Mutable | Points to |
| --- | --- | --- |
| `vX.Y.Z` (for example `v3.1.3`) | No | One exact release |
| `vX.Y` (for example `v4.0`) | Yes | The latest patch of that minor |
| `vX` (for example `v4`) | Yes | The latest `X.Y.Z` in that major |
| `latest` | Yes | The newest release across all majors |

- Pin production and security-sensitive pipelines to `vX.Y.Z` or a commit SHA.
- Use `vX.Y` to get patches automatically. Move to a new minor by hand.
- Use `vX` to get fixes and features without breaking changes.
- `latest` suits demos and quick starts. It isn't recommended for production.

The container images use the same scheme. See [Container images](#container-images).

## Pinning to a SHA

Annotated tags resolve to a *tag object* SHA, which Actions can't use in `uses:`.
Always pin to the **commit** SHA.
Get it with `git rev-list -n 1 vX.Y.Z`, not `git rev-parse vX.Y.Z`.
The release page also shows the commit SHA next to the tag.

## What bumps the number

- **Patch** (`x.y.Z`): bug fixes, security fixes, dependency updates and doc changes, with no change in behaviour.
  Patch release notes start with "Patch release".
- **Minor** (`x.Y.z`): new features that keep compatibility, such as a new optional input or a new policy field with a safe default.
- **Major** (`X.y.z`): **breaking** changes, for example:
  - a policy-schema change that makes existing `network-policy.yml` files invalid
  - renaming or removing an action input or output
  - changing a default in a way that can break existing pipelines, such as the default mode
  - tighter enforcement that refuses traffic an existing policy allowed

When a breaking change ships, we cut a new major, such as `v3`, and publish a new floating `v3` tag.
`latest` then moves to it.
`v2` keeps tracking the latest `2.x`, so pinned users aren't broken.

## Majors

| Major | `vX` points to | Upgrade guide |
| --- | --- | --- |
| 4 | Latest 4.x (current) | [Migrating to v4.0](docs/migrating-to-v4.md) |

v4 is the first release as Avimiot BuildFence.
Versions 1 to 3 were released as PipeWarden and are no longer published.
Read [Migrating to v4.0](docs/migrating-to-v4.md) if you come from PipeWarden.

## Container images

Container mode pulls images from `ghcr.io/ai-avimiot/buildfence*`.
Their tags follow the same rules as the action tags.

| Image tag | Points to |
| --- | --- |
| `:4.0.2` | That release, never moves |
| `:4.0` | Latest 4.0.x release (patches only) |
| `:4` | Latest 4.x release |
| `:latest` | Latest release |
| `:edge` | Latest commit on `main`, not released |
| `:<sha>` | One commit |

## Recommendation

- **Production and security-sensitive pipelines:** pin to an exact `vX.Y.Z` or a commit SHA. BuildFence is a supply-chain tool, so treat a mutable tag as a dependency that can change.
- **Patches only, automatically:** use `@v4.0` and the `:4.0` images. You get security fixes and dependency updates; a new minor is your choice.
- **Convenience within a major:** use `@v4` for fixes and features without breaking changes.
- **`@latest`** follows every release, including future majors. It can pull in breaking changes, so avoid it in production.
