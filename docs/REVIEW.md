# PR review dispositions

Review fixes retain a single shared implementation and move the disposable test
server into a separate public-API consumer; see [EMBEDDING.md](EMBEDDING.md).

| Finding | Disposition and regression evidence |
| --- | --- |
| Snapshot overwrites current policy/providers | Current explicit policy and runtime adapters retained; matching replay counters merged, old grants revoked, missing required adapters fail closed. Changed-policy/provider restore tests cover this. |
| Password change precedes required MFA | Common completion path enforces MFA before SSPR; each SSPR operation checks assurance. Direct bypass regression included. |
| Failed delivery corrupts MFA state/consumes slots | Validate and send before committing session mutation; failed send/limit permit retry with the existing page and another method. A separate ten-attempt bound includes uncertain failures; diagnostics emit a secret-free failure kind. |
| Provider argument logging | Provider contract forbids logging codes, handles and unmasked principals; delivery errors are sanitized. |
| Duplicate expensive secret verification/unbounded guessing | Authenticate once per endpoint; five bad guesses trigger a per-client cooldown before further derivation. PBKDF2 retained for caller-chosen secrets. |
| Snapshot write on read-only requests | Dirty-state tracking avoids unchanged encryption/fsync for explicit read-only routes; all other routes default to a checkpoint. Snapshot-byte regressions cover reads, unknown routes and mutation. |
| Ciphertext substring assertion | Removed vacuous assertion; independent IV/tag/ciphertext corruption must fail restoration. |
| Inconsistent tenant/realm casing | GUID, domain and tenant aliases use case-insensitive comparison; realm variants share normalized checks. |
| TAP scope alone allows escalation | TAP mutation requires both delegated permission and actual MFA assurance. |
| Device approval omits ngcmfa | Shared assurance predicate accepts mfa/ngcmfa consistently. |
| Cookie-name case | Accept documented and observed explicit cookie aliases; reject duplicates/conflicts without making arbitrary cookie names case-insensitive. |
| Report gate noise after build failure | Runtime coverage/artifact checks require the runtime step to have been attempted; partial runtime failures remain blocking. |
| Hard-coded test passwords | Intentional disposable fixtures, confined to tests and the separate test server. Normal/all-feature library contains no fixture module or test routes. CodeQL stays enabled without a blanket test exclusion. |

The suggestion to split the overall feature PR is organizational rather than a
correctness defect. The PR keeps its requested scope, with the
library/test-server boundary separated in code and independently compiled.
Historical intentionally failing CI comments were superseded by the explicitly
authorized narrow workarounds for the two open libhimmelblau bugs.

A subsequent review identified the TAP-only startup override and explicitly empty
client-registry edge cases. Independent configuration flags now preserve all
non-TAP policy on a TAP-only override and honor `clear_confidential_clients` on
restore. Regressions require MFA after TAP-only startup and reject application
credentials after explicitly clearing the registry. Per-client cooldown denial
of service is documented as an admission-control responsibility of the embedder.
