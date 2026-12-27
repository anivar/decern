- **Nested JSON can no longer abort `decern-serve`.** Built with serde_json below 1.0.157, the
  server parsed a `$serde_json::private::RawValue` member of a request as JSON a second time,
  outside the parser's depth limit, so one evaluation body overflowed a worker's stack and the
  process aborted. On the release build measured, a body of 17 KiB was enough. A caller the server
  had established could send it, and so could anyone able to reach a `--trust-proxy` port. The lock
  files move to serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), where
  that body is a `400`. A build that resolves its own dependencies needs serde_json 1.0.157 or
  later. Authored by @anivar.
