- The personal webhook relay has an HTTP API (`relay/1`). It issues relay keys with a
  scope, in code and over `/relay/v1/keys`. It accepts a relay key, an admin secret or
  the account's own token checked with the bank, and limits failed credentials per
  address. Keys are kept as SHA-256 digests, optionally in a `0600` state file. Serve the
  API with `Relay::serve`, or with `Receiver::relay_api_router` when the `axum` feature
  is on.
