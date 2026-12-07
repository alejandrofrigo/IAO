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

Implemented in the Android client branch:
- Native offer copy and a wallet panel that clearly labels the founding badge as provisional and shows verified credits as zero until a valid issuer receipt is accepted.
- Ed25519 reward-receipt verification with a domain-separated canonical payload and strict field validation.
- Local append-only JSONL receipt ledger with duplicate event rejection and atomic file replacement.
- Unit tests for valid issuer signatures, tamper rejection and malformed receipts.

Not yet implemented or accredited:
- No trusted reward-issuer public key is provisioned in the Android app.
- No backend endpoint issues signed reward receipts after verified shard placement.
- No real credits are issued, funded or redeemable; the wallet must remain at zero.
- No Android device build, emulator run or physical-device test has completed in this change.
- P2P transport and remote shard-placement receipts remain unavailable in the current Android client.

The client must not award credits based on local consent, locally generated offers, or self-reported storage. Only a receipt signed by a separately provisioned trusted issuer may be recorded.
