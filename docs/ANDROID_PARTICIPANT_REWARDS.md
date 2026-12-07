# IAOGPT Android Participant Rewards — Proposal v1

## Purpose
Offer Android device owners a clear, attractive and honest benefit for voluntarily hosting a small encrypted IAOGPT fragment. Participation is never a condition for using the ordinary IAOGPT client.

## Participant offer
- **Welcome benefit:** a one-time IAOGPT Founding Participant badge and a published allocation of non-transferable IAOGPT service credits after enrollment is verified and the first encrypted fragment is stored successfully.
- **Ongoing benefit:** additional service credits only for independently verified storage availability, under a published schedule and a funded rewards budget.
- **Premium access:** optional time-limited access to IAOGPT premium features only where those features exist and the service can actually deliver them.
- **Transparency:** the app shows earned, pending, redeemed and expired rewards, the exact earning rules, and the current redemption catalogue.

## Important launch restriction
No cash value, cryptocurrency, investment return, guaranteed income, guaranteed premium service, or external redemption is promised. Credits have no monetary value and redemption remains disabled until a real service catalogue, funding source, terms, anti-fraud controls and jurisdictional review are in place. The UI must label this clearly. Do not display fabricated balances or rewards as already earned.

## Android participation limits
- Android only; no iOS client or node.
- Participation is opt-in, with a clear consent screen and signed, revocable consent record.
- Maximum encrypted fragment storage: **500,000 bytes per device**.
- Never execute received fragments or remotely supplied code.
- No access to personal files, contacts, messages, photos, location or other personal data.
- CPU, memory-intensive work, compute, battery-intensive work and background execution remain disabled by default.
- Any additional network transfer, CPU/compute, battery use, or execution requires a separate, explicit permission and must be independently switchable.
- Persistent foreground operation requires valid signed consent, a visible notification and notification permission.
- Local revocation immediately stops participation, removes the locally held fragment and cancels pending work. Reward history may retain only the minimum pseudonymous audit record required by the published terms.

## Eligibility and anti-abuse
- Bind enrollment to a cryptographic device identity; never use IP address, URL, browser fingerprint or user-agent as proof of device authority.
- Award the welcome benefit once per eligible enrolled device identity, using an idempotent event.
- Do not reward self-reported storage. Require a signed placement receipt and periodic, privacy-preserving proof that the encrypted fragment remains available.
- Do not require continuous connectivity for the basic storage-only offer. If availability checks require network traffic, disclose frequency and data use and obtain separate network permission first.
- Detect duplicate identities, replayed receipts and fabricated proofs; provide an appeal path for withheld rewards.
- Do not penalize owners for pausing or revoking participation. Explain any effect on future unvested rewards before acceptance.

## Required app screens
1. Offer summary: exact storage cap, reward, limits, and what is not enabled.
2. Consent: separate toggles for storage, network checks, compute and persistent background operation; no bundled consent.
3. Rewards wallet: pending/earned/redeemed/expired ledger with signed event references.
4. Participation controls: pause, revoke, delete local fragment, and export a receipt.
5. Terms and status: reward schedule, funding/redemption status, privacy policy and support/appeal route.

## Required backend records
Use append-only, idempotent reward events with event ID, pseudonymous device ID, policy version, consent version, qualifying evidence reference, amount, status, timestamp and signature. Never store personal data in the reward ledger. Keep reward issuance separate from node admission and fragment custody.

## Acceptance tests
- Android-only build and UI; no iOS targets introduced.
- No reward before valid consent and verified fragment placement.
- Duplicate enrollment or replayed proof cannot issue a second welcome benefit.
- Revocation stops future accrual and local participation.
- Storage cap rejects any fragment allocation above 500,000 bytes.
- No code execution path exists for received fragments.
- With all optional permissions off, no compute, background work or periodic network checks occur.
- Reward ledger is reproducible from signed events and shows no false cash value or redemption.
- Tests cover offline state, pause, revoke, reinstall/recovery, duplicate proof, invalid signatures and reward-service outage.

## Delivery sequence
1. Merge this product/security contract.
2. Implement Android offer and consent UI against the actual signed consent model.
3. Implement idempotent reward ledger and verified placement receipt.
4. Add funded catalogue and redemption only after funding and legal review.
5. Run Android integration tests and publish evidence; do not claim production until backend, app and reward settlement are independently verified.


## Implementation snapshot (2026-12-07)

Implemented in the Android/backend branch:
- Native Android offer and wallet UI; founding badge remains provisional and the wallet remains zero without trusted signed receipts.
- Ed25519 reward receipt verification with a domain-separated canonical payload and strict field validation.
- Local bounded JSONL receipt ledger with duplicate rejection, fail-closed parsing and signature re-verification before totals are displayed.
- Backend opt-in registry verifies the Android storage offer against the participant's Ed25519 public key and enforces storage-only consent (500,000-byte cap, no CPU, compute, private-data access or code execution).
- Persistent Ed25519 reward issuer key and SQLite ledger stored under the configured persistent `IAO_STATE_DIR`.
- Coordinator/operator-only assignment API binds one target node, one ciphertext hash/size and at least two distinct enrolled verifier nodes; aggregate allocations cannot exceed the participant's signed 500,000-byte storage offer.
- One-time, expiring challenges bind each verifier to the exact assignment and ciphertext.
- Receipt issuance occurs only after two distinct enrolled verifier keys submit valid challenge-bound Ed25519 retrieval attestations. Receipts use the same canonical payload and domain separator as the Android verifier.
- Android signing helper hashes the bytes actually retrieved by a verifier and refuses to sign if the ciphertext hash or byte length differs from the assignment.
- Owner-signed remote revocation endpoint deactivates the exact Ed25519 participant identity and cancels pending assignments involving that node; local pause remains immediate even while offline.
- Python tests cover two-verifier issuance, self-verification rejection, tampering, replay, consent policy and issuer-key persistence.

Not yet implemented or accredited:
- The Android P2P transport remains an interface seam; the current worker deliberately does not claim network participation. A real libp2p transport must deliver ciphertext to target nodes and retrieve it from them for independent verification.
- Peer attestations are cryptographically attributable, challenge-bound statements by two enrolled peers; they are not hardware-backed proof of continuous storage. Durability requires repeated independent retrieval audits.
- The reward issuer key is generated on first boot and must remain on persistent protected storage. In production, issuance fails closed unless `IAO_EDGE_REWARD_ISSUER_KEY_PERSISTENT=true` is explicitly set and `IAO_EDGE_REWARD_ISSUER_KEY_PATH` points to durable protected storage. Operators must securely pin the published issuer public key in Android before accepting receipts; automatic key bootstrap over an unauthenticated channel is not trusted.
- Credits are non-monetary, unfunded service points in this release; redemption remains disabled.
- No Android device build, emulator run or physical-device P2P test has yet been accredited.

The client must not award credits based on local consent or a storage-node self-claim. The backend issues a signed receipt only after an operator-authorized assignment and two independent, active verifier identities submit valid retrieval attestations.
