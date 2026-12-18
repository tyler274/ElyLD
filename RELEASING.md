# Releasing ElyLD

* Manually trigger the release workflow to verify that it still works.
* Run `git cliff {previous version}...`
* Copy output into `CHANGELOG.md` and edit as necessary.
* The header for the release must be just the version number that is going to be released.
  * If in doubt, run the awk command from `release.yml`
* Change version in workspace `Cargo.toml`
* Search for `version = "{old version}"` for other places to update.
* Review the exact PR head and require passing CI before merging into `tyler274/ElyLD:main`.
* From a clean checkout of the merged commit, check the crates.io account and package names.
  The `linker-diff` and `benchmark-runner` tools are not part of the release. Do not publish
  under the upstream `linker-layout`, `linker-trace` or `linker-utils` names.
* Rehearse the release with `cargo publish --dry-run --workspace --exclude linker-diff --exclude benchmark-runner`.
  Cargo builds the packaged sources against a temporary registry in dependency order. Check the
  package list before removing `--dry-run` for an authorized release. Publication is not atomic:
  if crates.io rate-limits new packages, wait for the indicated retry time, check versions already
  published and resume with `cargo publish -p NAME` for each remaining package in dependency order.
* Check `cargo install --locked elyld` and the `libelyld` example outside the workspace.
* Trigger the github release action by pushing a tag for the version number.

```shell
git tag 0.6.0 # Where "0.6.0" is the number in Cargo.toml 
git push origin refs/tags/0.6.0
```

That should trigger the `release.yml` workflow in GitHub. You can follow its progress in the
[Actions tab](https://github.com/tyler274/ElyLD/actions) in GitHub.

When complete, it should create the release in [Releases](https://github.com/tyler274/ElyLD/releases).

Maintainers can then edit the release notes associated with the release.

If everything looks good, publish the release.
