# Incident runbook

## Kill switch: read-only mode

When an agent may be compromised or behaving strangely:

```bash
export SECUREMCP_READ_ONLY=true    # restart the gateway
```

Every tool not marked `readOnlyHint` is refused. Agents can still look things up but
cannot send, pay, delete or post.

## Suspected injection or hijacked agent

1. Turn on the kill switch.
2. Read the audit log. Each `call` record has:
   - the tool and the effect (permit, confirm-approved, confirm-denied, forbid, blocked);
   - which arguments came from untrusted content;
   - the reasons.

   `gw.audit.verify()` must be true before you rely on it.
3. Look at `confirm-approved` records with untrusted arguments. These are the actions a
   human let through.
4. Find the untrusted source: the `tool:` source in the labels (an email id, a page, a
   file). Quarantine or delete it.
5. Check the agent's memory review queue (`MemoryStore.review_queue()`) for writes from
   the same session.

## A third-party server changed (rug-pull alert)

A `rug_pull_blocked` audit event means a server's tool definitions changed after
approval. The tool is already blocked.
1. Diff the new definitions against the pinned hashes (`Pins.diff`).
2. Run `securemcp scan-manifest` on the new `tools/list`.
3. Only if it is clean and expected, re-approve with `gateway.reapprove(server)`.

## New third-party server request

1. The publisher's signing key goes into the trust store only after review.
2. Run `securemcp scan-manifest` on its tools.
3. Add explicit `permit` rules. The default is deny, so nothing is usable until listed.
4. Run local servers in `docker` mode.

## Credential exposure

Agents never hold credentials, so rotate the **gateway's** service credentials and its
vault key (`SECUREMCP_VAULT_KEY`). Every outstanding token becomes invalid immediately.
Tokens expire in 60 seconds anyway and are single-use.
