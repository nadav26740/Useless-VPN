## What and why

<!-- What does this change, and why? Link the issue: "Fixes #123" closes it when this is merged. -->

Fixes #

## How it was tested

<!-- The tests you added or changed, and anything you ran by hand. -->

## Checklist

- [ ] The Debug build has no warnings, and `ctest --test-dir build --output-on-failure` passes
- [ ] `cmake --build build --target tidy` passes
- [ ] For changes to the data path, TUN, routes or nftables: the root tests and `tests/e2e/run.sh` / `run_server.sh` pass
- [ ] New or changed behavior has a test, and a bug fix has a test that failed before it
- [ ] Changes to the protocol, a decision, a public interface or the dependencies were agreed in an issue first
- [ ] No secret is logged, and secrets are kept in `SecretBytes`
- [ ] The docs are updated (`docs/`, README, and the `SRD/` file for an approved design change)

<!-- See CONTRIBUTING.md for the full rules. -->
