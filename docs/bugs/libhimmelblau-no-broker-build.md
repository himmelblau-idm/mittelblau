# Published libhimmelblau 0.8.47 does not compile without the broker feature

A minimal application depending on the advertised optional-broker library fails
before it can use PublicClientApplication:

```toml
[dependencies]
libhimmelblau = { version = "=0.8.47", default-features = false }
```

Reproduce with the checked-in tests/public-client-features workspace:

```sh
cargo check --locked --manifest-path tests/public-client-features/Cargo.toml
```

Observed with the published unmodified crate: errors include unresolved broker
imports/types, `Regex` used while its import is gated behind `broker`, and
`StructuredTgt` referenced while the struct is gated behind `broker`. The earlier
full-client attempt produced 77 compiler errors. This is a compilation defect,
not a Mittelblau endpoint failure.

Expected: the public-client-only feature configuration compiles. Gate
broker-only imports/types/implementations consistently, or make dependencies
required where non-broker code genuinely uses them. Do not require downstream
applications to enable unrelated broker functionality to compile a public client.

Mittelblau's full interop suite enables broker because it tests enrollment,
Hello and PRT. A separate non-optional CI job compiles the public-client-only
fixture and must fail while this upstream defect remains. It has no
continue-on-error, expected-failure wrapper or ignored test.


Filed for the libhimmelblau component in the central Himmelblau tracker:
https://github.com/himmelblau-idm/himmelblau/issues/2078
