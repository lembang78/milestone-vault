# MilestoneVault protocol

Milestone escrow for bounties and freelance work on Cardano. A **sponsor**
locks the full payment for one milestone in a single escrow UTxO. The money
leaves in exactly one of three ways: the sponsor approves the work and the
**beneficiary** is paid in full, an **arbiter** resolves a dispute in the
beneficiary's favour, or the deadline passes with no release and the sponsor
refunds in full. There are no partial payouts in v1.

The validator composes the contracts-library **Settings** protocol the same
way the scaffold gift card does: every spend reads the Settings UTxO as a
reference input and is refused while `pause_protocol` is `True`.

## Actors

| Actor       | Role                                                                 |
|-------------|----------------------------------------------------------------------|
| Sponsor     | Funds the escrow. Approves release, or refunds after the deadline.  |
| Beneficiary | Does the work. Receives the full locked value on release.           |
| Arbiter     | Named at lock time. Can release to the beneficiary in a dispute.    |
| Admin       | Owns the Settings instance; can pause/unpause the whole protocol.   |

Sponsor and arbiter are identified by verification-key hash (they must sign).
The beneficiary is identified by full address (they only receive; a script
address is allowed). The admin never touches escrow funds directly — pause
only blocks spends (see Threat model).

## State machine

One escrow UTxO per milestone, at the `milestone_vault` script address
(parameterised only by the Settings instance, so all escrows for one
deployment share an address and are distinguished by datum + UTxO reference).

```
            lock (sponsor funds UTxO + inline datum)
                          │
                          ▼
                       LOCKED ──Release (sponsor signs)──────────► PAID (beneficiary)
                          │
                          ├──ArbiterRelease (arbiter signs)─────► PAID (beneficiary)
                          │
                          └──Refund (sponsor signs,
                              validity entirely after deadline)─► REFUNDED (sponsor)
```

Every transition consumes the escrow UTxO; there is no continuing escrow
output and no on-chain state after payout. Release and ArbiterRelease have
no time restriction: a sponsor may approve late, and an arbiter must be able
to settle a dispute after the deadline. After the deadline, Refund and a
release race each other — whichever transaction lands first wins, because
both consume the same UTxO. Parties who need certainty should treat the
deadline as the point after which the sponsor *may* reclaim.

## Datum and redeemer

Inline datum, written by the sponsor at lock time:

```aiken
pub type MilestoneDatum {
  sponsor: VerificationKeyHash,
  beneficiary: Address,
  arbiter: VerificationKeyHash,
  deadline: Int, // POSIX time, milliseconds
}
```

Redeemer:

```aiken
pub type MilestoneRedeemer {
  Release        // constructor 0
  ArbiterRelease // constructor 1
  Refund         // constructor 2
}
```

Validator parameters (fixed at deployment, never taken from datum/redeemer):
`settings_policy: PolicyId`, `settings_token_name: AssetName` — the
contracts-library Settings NFT that gates this deployment.

## Spend rules (all paths)

1. **Not paused.** A reference input holds the settings NFT (policy + name
   from the validator parameters) with a well-formed `SettingsDatum`, and
   `pause_protocol` is `False`. Missing/malformed/wrong-instance settings
   fail the spend.
2. **Single escrow per transaction.** Exactly one input sits at the escrow
   script address (the input being validated). This blocks the satisfaction
   attack where several escrows are spent in one transaction and a single
   payout output is counted by every validator instance.
3. **Full value to the right party.** The sum of outputs paying the
   recipient covers every asset locked in the escrow UTxO — lovelace and
   any native tokens, quantity by quantity. Outputs may exceed the locked
   value (e.g. the spender adds their own change); the transaction fee is
   paid from the spender's wallet inputs, never deducted from the payout
   check. For Release/ArbiterRelease the recipient is the datum's exact
   beneficiary address; for Refund it is any address whose payment
   credential is the sponsor's verification key.

Per-redeemer rules:

| Redeemer       | Signer required | Time rule                                             | Payout to   |
|----------------|-----------------|-------------------------------------------------------|-------------|
| Release        | sponsor         | none                                                  | beneficiary |
| ArbiterRelease | arbiter         | none                                                  | beneficiary |
| Refund         | sponsor         | validity range entirely after `deadline` (lower bound > deadline) | sponsor |

"Entirely after" uses the transaction validity range, so a refund
transaction must set a finite lower validity bound greater than the
deadline; an unbounded-below range can never refund. This is the standard
eUTxO way to prove "now is past the deadline" to a validator.

## Transactions

### Lock

| | |
|---|---|
| Inputs  | Sponsor funding UTxOs. |
| Outputs | Escrow UTxO at the `milestone_vault` address holding the full milestone value, with the inline `MilestoneDatum`. Change back to sponsor. |

Locking is permissionless — anyone can create a UTxO at the script address
with any datum. That is safe (they can only lock their own funds under rules
they chose), but it means **off-chain code must verify the datum, the locked
value, and the UTxO reference before treating an escrow as real** (see datum
spoofing below). The beneficiary should only start work after checking the
escrow UTxO themselves.

### Release / ArbiterRelease / Refund

| | |
|---|---|
| Inputs  | The escrow UTxO (exactly one script input), plus spender wallet UTxOs for fees/collateral. |
| Reference inputs | The Settings UTxO. |
| Signers | Sponsor (Release/Refund) or arbiter (ArbiterRelease) in `extra_signatories`. |
| Validity | Refund only: lower bound > `deadline`. |
| Outputs | ≥ full locked value to beneficiary (Release/ArbiterRelease) or sponsor (Refund); change anywhere. |

## Invariants

1. **Funds move only by the three paths.** Value at the escrow address
   leaves only via Release, ArbiterRelease, or Refund under the rules above.
2. **No double-claim.** Each milestone is one UTxO; spending it consumes it.
   The single-escrow-per-transaction rule stops one payout from satisfying
   two escrows at once.
3. **Full payout, no leakage.** The recipient's outputs cover every locked
   asset in full; the validator never lets part of the value drift to a
   third party.
4. **Right signer, right recipient.** Release/Refund need the sponsor's
   signature, ArbiterRelease the arbiter's; payouts can only go to the
   datum's beneficiary (release) or sponsor credential (refund).
5. **No early refund.** Refund is impossible until the validity range proves
   the deadline has passed.
6. **Pause.** While `pause_protocol` is `True`, no escrow can be spent on
   any path. Which Settings instance counts is fixed by validator
   parameters, never by datum or redeemer.

## Threat model

- **Double-claim / satisfaction.** Two escrows spent together, one payout
  counted twice → blocked by invariant 2 (exactly one script-address input).
  Replaying a payout for the same escrow is impossible: the UTxO is gone.
- **Wrong signer.** Beneficiary or a stranger tries to release/refund →
  signature checks against datum sponsor/arbiter key hashes.
- **Early refund.** Sponsor reclaims before the beneficiary's time is up →
  validity-range check (invariant 5). Note the sponsor can still *release*
  early; that only pays the beneficiary sooner.
- **Pause bypass.** Spending with a fake/self-made Settings UTxO, or none →
  the settings NFT policy/name come from validator parameters; a reference
  input without that NFT, or with a malformed datum, fails. Pause is an
  incident brake, and its cost is trust: **a paused protocol also blocks
  post-deadline refunds**, so the admin can freeze funds by pausing and
  never unpausing. Mitigations today: Settings changes go through the
  library's propose/apply delay, so a pause is publicly visible before it
  takes effect. Exempting post-deadline refunds from pause is the first
  candidate change for v2.
- **Value leakage.** Payout output short by some lovelace or missing a
  locked native token, remainder quietly kept → per-asset coverage check
  over the aggregated recipient outputs (invariant 3). Splitting the payout
  across several outputs to the same recipient is allowed and summed.
- **Datum spoofing.** Attacker creates look-alike escrows (same address,
  beneficiary = themselves, or a tiny locked amount) to trick a beneficiary
  into working, or a sponsor into thinking they funded a milestone. The
  validator cannot prevent UTxOs being created; defence is off-chain:
  always verify datum fields, locked value, and UTxO reference from chain
  data before trusting an escrow. A malformed datum simply makes that UTxO
  unspendable by this validator — the creator's problem, nobody else's.
- **Arbiter collusion / sponsor-arbiter same person.** The datum can name
  any arbiter, including the sponsor. That is a social choice made at lock
  time; the beneficiary must check the arbiter field before accepting.
- **Deadline races.** After the deadline, sponsor refund vs arbiter release
  race; first confirmed transaction wins (see State machine).

## Out of scope (v1)

- Partial / streamed release (linear vesting composition is a later slice).
- Multiple milestones in one transaction (blocked on purpose, invariant 2).
- Beneficiary-initiated claim with proof of work; milestone acceptance is
  the sponsor's/arbiter's judgement, not verified on-chain.
- Arbiter fees, sponsor cancellation before deadline, datum updates,
  escrow transfer to a new beneficiary.
- Frontend, off-chain builders, and preprod deployment (slice 2).
- Mainnet anything. Testnet/devnet only during the hackathon.

## Implementation

- Validator: `on-chain/validators/milestone_vault.ak` (Aiken), composing
  `protocol_settings.read` exactly like `redeem` in `giftcard.ak`. The gift
  card validators stay in the blueprint for now because the off-chain
  component still binds to them; slice 2 replaces those bindings.
- Transactions: `off-chain/` (MeshJS) — slice 2.
- Compiled validators: `blueprint/plutus.json` (CIP-57 blueprint).
