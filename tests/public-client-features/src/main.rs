// This is deliberately a real public-client consumer. Compilation failures in
// the published non-broker configuration must fail CI and stay visible upstream.
fn main() {
    let _ = himmelblau::auth::PublicClientApplication::new("public-client", None);
}
