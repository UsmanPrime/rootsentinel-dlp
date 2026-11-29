# Contributing

Keep changes focused and describe the behavior and verification in the pull request.

Before committing, inspect the diff, run the relevant checks and verify the synthetic
fixture manifests. Review staged files for runtime data, credentials, instructor
documents and machine-specific paths.

Backend checks run from `backend`; frontend checks run from `frontend`. See
[testing](docs/testing.md) and the [developer guide](docs/developer-guide.md). Stop
the project's dev server before reinstalling dependencies on Windows. Keep runtime
data outside OneDrive.

Cryptographic or filesystem changes require another team member's review before
release. Document specification changes first, preserve old profile semantics, and
add tests that would fail for the bug being fixed. Frontend policy decisions must
not replace server authorization. New features must not weaken failure behavior.

`main` is protected. Work on a branch and merge only after CI passes. A push to
`main` deploys the hosted demo once its checks pass, so treat every push to `main`
as a deploy ([deployment](docs/deployment.md)).
