# webauthn-rs integration tests

This contains end to end tests with `webauthn-rs` and `webauthn-rs-core`.

To run the tests:

```sh
cargo test -p integration-tests
```

This crate is not intended for publication, and is part of our CI process.

This currently validates behaviour using `webauthn-authenticator-rs`' soft token.
