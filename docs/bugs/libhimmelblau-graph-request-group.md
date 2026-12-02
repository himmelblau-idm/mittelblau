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

Application impact checked against Himmelblau main
`1644640b0407c1700977d313c9d081d6fdd664c1`: no application calls to
`Graph::request_group` were found. This is a latent library API defect, not a
failure in Himmelblau's deployed group-membership path.

* The provider's [user-token conversion](https://github.com/himmelblau-idm/himmelblau/blob/1644640b0407c1700977d313c9d081d6fdd664c1/src/common/src/idprovider/himmelblau.rs#L4490)
  calls `request_user_groups_by_user_id`, whose `/users/{id}/memberOf` collection
  is decoded through `fetch_all_pages`/`GraphPage<DirectoryObject>`.
* The resolver's [cache update](https://github.com/himmelblau-idm/himmelblau/blob/1644640b0407c1700977d313c9d081d6fdd664c1/src/common/src/resolver.rs#L3332)
  stores the groups obtained during authentication.
* The provider's [direct group lookup](https://github.com/himmelblau-idm/himmelblau/blob/1644640b0407c1700977d313c9d081d6fdd664c1/src/common/src/idprovider/himmelblau.rs#L4049)
  returns `BadRequest`, relying on those cached groups rather than calling the
  broken helper.

The interop suite deliberately calls the helper to attempt all public library
request paths; that goes beyond the methods used by the current daemon.

Expected: deserialize `GraphPage<GroupObject>` (including pagination), select a
matching group, and handle no match/multiple matches according to an explicit
lookup contract. Preserve OData escaping for names containing apostrophes.

Reproduction in Mittelblau: run the `broker` scenario in tests/interop. It calls
the published unmodified client against a real local HTTPS EntraServer with a
valid issued Graph bearer. The test independently checks the collection response,
continues exercising the remaining requests, and independently validates the
correct collection response. The original run failed on this defect. At the
maintainer's request, current CI tolerates only this specific InvalidJson error
and emits a warning; every other error or invalid response still fails. The
upstream bug remains open and a fixed client is accepted normally.


Filed for the libhimmelblau component in the central Himmelblau tracker:
https://github.com/himmelblau-idm/himmelblau/issues/2077
