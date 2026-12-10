use aiken/collection/list
use aiken/crypto.{VerificationKeyHash}
use aiken/interval
use cardano/address.{
  Address, VerificationKey, from_script, from_verification_key,
}
use cardano/assets.{AssetName, Assets, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, NoDatum, Output, OutputReference, Transaction, placeholder,
}
use helpers.{
  mock_output_reference, test_policy_id, test_settings_policy,
  test_settings_token_name, with_settings,
}
use protocol_settings

// MilestoneVault: one escrow UTxO per milestone (see spec/milestone-vault.md).
// The sponsor locks the full milestone value with an inline MilestoneDatum.
// It leaves in full, in exactly one of three ways:
//   Release        - sponsor signs, beneficiary is paid.
//   ArbiterRelease - arbiter signs, beneficiary is paid (dispute path).
//   Refund         - sponsor signs after the deadline, sponsor is repaid.
// Every path is gated by the contracts-library Settings protocol, composed
// exactly like the gift card's `redeem` validator: the Settings UTxO is read
// as a reference input and the spend is refused while `pause_protocol` is
// True. Which Settings instance counts is fixed by the validator parameters,
// never by the datum or redeemer.

/// Inline datum of an escrow UTxO, written by the sponsor at lock time.
/// Sponsor and arbiter are key hashes (they must sign); the beneficiary is a
/// full address (they only receive, so a script address is allowed).
pub type MilestoneDatum {
  sponsor: VerificationKeyHash,
  beneficiary: Address,
  arbiter: VerificationKeyHash,
  /// POSIX time in milliseconds. Refund requires a validity range entirely
  /// after this point.
  deadline: Int,
}

/// How the escrow is being spent.
pub type MilestoneRedeemer {
  Release
  ArbiterRelease
  Refund
}

/// Sum of the values of every output accepted by `is_recipient`.
fn paid_to(outputs: List<Output>, is_recipient: fn(Output) -> Bool) -> Assets {
  list.foldl(
    outputs,
    assets.zero,
    fn(output, total) {
      if is_recipient(output) {
        assets.merge(total, output.value)
      } else {
        total
      }
    },
  )
}

/// True when `payout` covers every asset in `locked`, quantity by quantity
/// (lovelace and native tokens alike). Overpayment is allowed: the spender
/// may add their own funds, and the fee comes from wallet inputs, so the
/// payout is never required to be exact — only never short.
fn covers(locked: Assets, payout: Assets) -> Bool {
  assets.reduce(
    locked,
    True,
    fn(policy_id, asset_name, quantity, ok) {
      ok && assets.quantity_of(payout, policy_id, asset_name) >= quantity
    },
  )
}

validator milestone_vault(
  settings_policy: PolicyId,
  settings_token_name: AssetName,
) {
  spend(
    datum: Option<MilestoneDatum>,
    redeemer: MilestoneRedeemer,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    // A malformed or missing datum makes the UTxO unspendable here.
    expect Some(datum) = datum
    let settings = protocol_settings.read(
      tx,
      settings_policy,
      settings_token_name,
    )
    // The escrow input being validated, and its locked value.
    expect Some(own_input) = list.find(
      tx.inputs,
      fn(input) { input.output_reference == own_ref },
    )
    let locked = own_input.output.value
    // Exactly one input at the escrow script address. Without this, several
    // escrows spent in one transaction could all be "satisfied" by a single
    // payout output counted once per validator instance.
    let script_inputs = list.filter(
      tx.inputs,
      fn(input) { input.output.address == own_input.output.address },
    )
    expect [only_input] = script_inputs
    expect only_input.output_reference == own_ref

    let signed_by = fn(hash) { list.has(tx.extra_signatories, hash) }
    let beneficiary_paid = covers(
      locked,
      paid_to(tx.outputs, fn(output) { output.address == datum.beneficiary }),
    )
    let sponsor_paid = covers(
      locked,
      paid_to(
        tx.outputs,
        fn(output) {
          when output.address.payment_credential is {
            VerificationKey(hash) -> hash == datum.sponsor
            _ -> False
          }
        },
      ),
    )

    !settings.pause_protocol && when redeemer is {
      Release -> signed_by(datum.sponsor) && beneficiary_paid
      ArbiterRelease -> signed_by(datum.arbiter) && beneficiary_paid
      Refund ->
        signed_by(datum.sponsor) && sponsor_paid && interval.is_entirely_after(
          tx.validity_range,
          datum.deadline,
        )
    }
  }

  else(_) {
    fail
  }
}

// --------------------------------- TESTS --------------------------------------

const sponsor = #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const beneficiary_key =
  #"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

const arbiter = #"cccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

const attacker = #"dddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

const deadline = 1_800_000_000_000

const locked_lovelace = 10_000_000

fn beneficiary_address() -> Address {
  from_verification_key(beneficiary_key)
}

fn escrow_address() -> Address {
  // Any script address; in production this is the milestone_vault address.
  from_script(#"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
}

fn test_datum() -> MilestoneDatum {
  MilestoneDatum {
    sponsor,
    beneficiary: beneficiary_address(),
    arbiter,
    deadline,
  }
}

/// Locked value: lovelace plus a native token, so tests prove the payout
/// check covers every asset, not just ADA.
fn locked_value() -> Assets {
  assets.from_lovelace(locked_lovelace)
    |> assets.add(test_policy_id, "bounty", 5)
}

fn escrow_input(index: Int) -> Input {
  Input {
    output_reference: mock_output_reference(index),
    output: Output {
      address: escrow_address(),
      value: locked_value(),
      datum: InlineDatum(test_datum()),
      reference_script: None,
    },
  }
}

fn payout_output(to: Address, value: Assets) -> Output {
  Output { address: to, value, datum: NoDatum, reference_script: None }
}

/// A well-formed Release transaction; tests mutate one field at a time.
fn release_tx() -> Transaction {
  Transaction {
    ..placeholder,
    inputs: [escrow_input(0)],
    outputs: [payout_output(beneficiary_address(), locked_value())],
    extra_signatories: [sponsor],
  }
    |> with_settings(False)
}

fn run(tx: Transaction, redeemer: MilestoneRedeemer) -> Bool {
  milestone_vault.spend(
    test_settings_policy,
    test_settings_token_name,
    Some(test_datum()),
    redeemer,
    mock_output_reference(0),
    tx,
  )
}

test success_release() {
  run(release_tx(), Release)
}

test success_arbiter_release() {
  let tx = Transaction { ..release_tx(), extra_signatories: [arbiter] }
  run(tx, ArbiterRelease)
}

test success_refund_after_deadline() {
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(from_verification_key(sponsor), locked_value())],
    validity_range: interval.after(deadline + 1),
  }
  run(tx, Refund)
}

test success_release_split_outputs() {
  // Payout split across two outputs to the beneficiary still sums in full.
  let half = assets.from_lovelace(locked_lovelace / 2)
    |> assets.add(test_policy_id, "bounty", 5)
  let tx = Transaction {
    ..release_tx(),
    outputs: [
      payout_output(beneficiary_address(), half),
      payout_output(
        beneficiary_address(),
        assets.from_lovelace(locked_lovelace / 2),
      ),
    ],
  }
  run(tx, Release)
}

test fail_release_without_sponsor_signature() fail {
  let tx = Transaction { ..release_tx(), extra_signatories: [attacker] }
  run(tx, Release)
}

test fail_release_to_wrong_address() fail {
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(from_verification_key(attacker), locked_value())],
  }
  run(tx, Release)
}

test fail_release_short_payout() fail {
  // One lovelace short: value must not leak.
  let short = assets.from_lovelace(locked_lovelace - 1)
    |> assets.add(test_policy_id, "bounty", 5)
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(beneficiary_address(), short)],
  }
  run(tx, Release)
}

test fail_release_missing_locked_token() fail {
  // Full lovelace but the locked native token is kept back.
  let tx = Transaction {
    ..release_tx(),
    outputs: [
      payout_output(
        beneficiary_address(),
        assets.from_lovelace(locked_lovelace),
      ),
    ],
  }
  run(tx, Release)
}

test fail_arbiter_release_without_arbiter() fail {
  // Sponsor signature does not substitute for the arbiter on this path.
  run(release_tx(), ArbiterRelease)
}

test fail_refund_before_deadline() fail {
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(from_verification_key(sponsor), locked_value())],
    validity_range: interval.before(deadline),
  }
  run(tx, Refund)
}

test fail_refund_unbounded_validity() fail {
  // No finite lower bound proves nothing about "now": refund must fail even
  // with the right signer and payout (placeholder range is everything).
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(from_verification_key(sponsor), locked_value())],
  }
  run(tx, Refund)
}

test fail_refund_by_non_sponsor() fail {
  let tx = Transaction {
    ..release_tx(),
    outputs: [payout_output(from_verification_key(sponsor), locked_value())],
    extra_signatories: [arbiter],
    validity_range: interval.after(deadline + 1),
  }
  run(tx, Refund)
}

test fail_refund_to_beneficiary() fail {
  // After the deadline the sponsor still cannot redirect the refund check:
  // paying the beneficiary does not satisfy a Refund.
  let tx = Transaction {
    ..release_tx(),
    validity_range: interval.after(deadline + 1),
  }
  run(tx, Refund)
}

test fail_release_when_paused() fail {
  let tx = Transaction {
    ..placeholder,
    inputs: [escrow_input(0)],
    outputs: [payout_output(beneficiary_address(), locked_value())],
    extra_signatories: [sponsor],
  }
    |> with_settings(True)
  run(tx, Release)
}

test fail_release_without_settings_reference() fail {
  let tx = Transaction {
    ..placeholder,
    inputs: [escrow_input(0)],
    outputs: [payout_output(beneficiary_address(), locked_value())],
    extra_signatories: [sponsor],
  }
  run(tx, Release)
}

test fail_release_with_wrong_settings_instance() fail {
  // A Settings UTxO is present, but under a different policy than the
  // validator parameters fix: a self-made "unpaused" settings must not count.
  milestone_vault.spend(
    #"22222222222222222222222222222222222222222222222222222222",
    test_settings_token_name,
    Some(test_datum()),
    Release,
    mock_output_reference(0),
    release_tx(),
  )
}

test fail_two_escrows_one_payout() fail {
  // Satisfaction attack: two escrows, one payout covering only one of them.
  let tx = Transaction {
    ..release_tx(),
    inputs: [escrow_input(0), escrow_input(1)],
  }
  run(tx, Release)
}

test fail_missing_datum() fail {
  milestone_vault.spend(
    test_settings_policy,
    test_settings_token_name,
    None,
    Release,
    mock_output_reference(0),
    release_tx(),
  )
}
