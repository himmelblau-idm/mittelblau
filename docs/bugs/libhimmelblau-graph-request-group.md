# Graph::request_group decodes a Graph collection as a single GroupObject

Affected: published libhimmelblau 0.8.47; the same implementation is present in
himmelblau-idm/libhimmelblau main as inspected on 2026-12-01.

`Graph::request_group` sends:

```http
GET /v1.0/groups?$filter=displayName%20eq%20%27ci-users%27
Authorization: Bearer <issued user token>
```

A correct Graph collection response is:

```json
{"value":[{"id":"9921a5b0-a2b7-4fcb-a61e-20525f341d60","displayName":"ci-users","securityEnabled":true}]}
```

The function deserializes the entire response into `GroupObject`, producing
`MsalError::InvalidJson` with `missing field displayName`. A collection's
properties are nested in `value`, not at the root. A real matching group cannot
be returned by this function against a standards-shaped Graph collection.

Expected: deserialize `GraphPage<GroupObject>` (including pagination), select a
matching group, and handle no match/multiple matches according to an explicit
lookup contract. Preserve OData escaping for names containing apostrophes.

Reproduction in Mittelblau: run the `broker` scenario in tests/interop. It calls
the published unmodified client against a real local HTTPS EntraServer with a
valid issued Graph bearer. The test independently checks the collection response,
continues exercising the remaining requests, then propagates the client failure.
CI must fail; this is not an expected-error pass or an xfail.


Filed for the libhimmelblau component in the central Himmelblau tracker:
https://github.com/himmelblau-idm/himmelblau/issues/2077
