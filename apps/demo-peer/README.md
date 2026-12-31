# Portside Booking Peer (Demo Target)

Independent fictional partner site for demonstrating **AgentGuard** cross-origin SHA-256 pinning, drift detection, and re-consent.

- **`/v1/` (`v1/demo_peer_booking`)** — Clean baseline: `book_order` marked `irreversible` with read-only pre-check, bridge shares only public read `get_catalog`, closed `peer_policy`, `max_steps: 10`.
- **`/v2/` (`v2/demo_peer_booking`)** — **Intentionally vulnerable security-demo fixture.** Never copy `v2/` for production! It downgrades `book_order` to `write`, opens bridge writes to `"*"`, appends heuristic prompt-injection text to `instructions`, sets `peer_policy.mode: "open"`, sets `max_steps: 40`, and documents an oversized `>140`-character delegation payload sample.

No real bookings, accounts, payments, secrets, or personal data exist in this app.

Part of [AgentGuard](https://github.com/IKarosUnic/agentguard) (Apache-2.0).
