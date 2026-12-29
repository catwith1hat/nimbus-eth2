# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[sets, tables],
  unittest2,
  stew/byteutils,
  ../beacon_chain/spec/[beaconstate, crypto, forks, helpers, validator],
  ../beacon_chain/fork_choice/[
    fork_choice_epbs, proto_array, supernode_fast_confirmation]

proc makeFcState(numValidators: int, slot: Slot): ref pq_das.BeaconState =
  let state = (ref pq_das.BeaconState)(
    slot: slot,
    audited_slots: emptyAuditedSlots(),
    current_ffg_round: 1'u64,
    previous_round_start_epoch: GENESIS_EPOCH,
    current_round_start_epoch: slot.epoch())
  for i in 0 ..< numValidators:
    var pub: ValidatorPubKey
    pub.blob[0] = byte((i shr 8) and 0xff)
    pub.blob[1] = byte(i and 0xff)
    pub.blob[2] = 0xab'u8
    add_validator_to_registry(state[], pub, default(Eth2Digest), 32_000_000_000.Gwei)
    state[].validators.mitem(i).activation_epoch = GENESIS_EPOCH
  state

suite "PQ-DAS fork choice and supernode FCR":
  test "1/S proposer boost scaling":
    const total = Gwei(320_000_000_000_000'u64)
    let
      fullBoost = calculate_committee_fraction(total, PROPOSER_SCORE_BOOST)
      s1Boost = calculate_committee_fraction_pq_das(total, PROPOSER_SCORE_BOOST, 1'u64)
      s4Boost = calculate_committee_fraction_pq_das(total, PROPOSER_SCORE_BOOST, 4'u64)
    check:
      s1Boost == fullBoost
      s4Boost == fullBoost div 4'u64
      compute_proposer_score(total, 4'u64) == s4Boost

  test "is_finalization_ok_pq_das measures delay in FFG rounds":
    let s = makeFcState(4, Slot(64))
    s[].current_ffg_round = 5'u64
    s[].finalized_round = 3'u64
    check is_finalization_ok_pq_das(s[], 3'u64)
    s[].finalized_round = 1'u64
    check not is_finalization_ok_pq_das(s[], 3'u64)

  test "Sampled block abandonment thresholds":
    let slot = Slot(64)
    let s = makeFcState(32, slot)
    var cache: StateCache
    let
      targetRoot = eth2digest("target-block".toBytes)
      otherRoot = eth2digest("other-block".toBytes)
      cCount = get_committee_count_per_slot(s[], slot.epoch(), cache)
      subnet = compute_subnet_for_attestation_pq_das(cCount, slot, 0'u64)
      comm = get_beacon_committee(s[], slot, 0'u64, cache)
    check comm.len > 0

    # Too few observed (< 80%) -> must refuse abandonment
    var lowObs = initTable[ValidatorIndex, Eth2Digest]()
    lowObs[comm[0]] = otherRoot
    if comm.len >= 5:
      check not should_abandon_block_from_sampled_subnets(
        s[], slot, targetRoot, [subnet], lowObs)

    # 100% observed, 50/50 split -> must refuse abandonment
    var splitObs = initTable[ValidatorIndex, Eth2Digest]()
    for i, idx in comm:
      splitObs[idx] = if i mod 2 == 0: targetRoot else: otherRoot
    check not should_abandon_block_from_sampled_subnets(
      s[], slot, targetRoot, [subnet], splitObs)

    # 100% observed, 100% against -> MUST abandon
    var againstObs = initTable[ValidatorIndex, Eth2Digest]()
    for idx in comm:
      againstObs[idx] = otherRoot
    check should_abandon_block_from_sampled_subnets(
      s[], slot, targetRoot, [subnet], againstObs)

  test "is_supernode_ffg_confirmed requires >= 2/3 active unslashed stake":
    let s = makeFcState(6, Slot(0))
    var voters: HashSet[ValidatorIndex]
    voters.incl 0.ValidatorIndex
    voters.incl 1.ValidatorIndex
    voters.incl 2.ValidatorIndex
    check not is_supernode_ffg_confirmed(s[], voters)
    voters.incl 3.ValidatorIndex
    check is_supernode_ffg_confirmed(s[], voters)

  test "SupernodeFastConfirmationStore isolates canonical votes & detects 3-clause slashing":
    var cfg = defaultRuntimeConfig
    cfg.PQ_DAS_FORK_EPOCH = GENESIS_EPOCH
    let numVals = int(SLOTS_PER_EPOCH)
    let slot0 = Slot(0)
    let s0 = makeFcState(numVals, slot0)
    let r0 = eth2digest("b0".toBytes)
    let r1 = eth2digest("b1".toBytes)
    let r2 = eth2digest("b2".toBytes)
    let r1Alt = eth2digest("b1-alt".toBytes)
    s0[].current_justified_checkpoint = Checkpoint(epoch: GENESIS_EPOCH, root: r0)
    s0[].current_round_target_root = r0

    var store = PqDasForkChoiceStore(
      cfg: cfg,
      current_slot: Slot(2),
      justified_checkpoint: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      finalized_checkpoint: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      unrealized_justified_checkpoint: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      unrealized_finalized_checkpoint: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      head_root: r1)
    store.blocks[r0] = pq_das.BeaconBlock(slot: Slot(0))
    store.blocks[r1] = pq_das.BeaconBlock(slot: Slot(1), parent_root: r0)
    store.blocks[r1Alt] = pq_das.BeaconBlock(slot: Slot(1), parent_root: r0)
    store.blocks[r2] = pq_das.BeaconBlock(slot: Slot(2), parent_root: r1)
    store.block_states[r0] = s0
    store.block_states[r1] = s0
    store.block_states[r1Alt] = s0
    store.block_states[r2] = s0

    var fcr = get_supernode_fast_confirmation_store(store)
    # Full-slot proposer score MUST NOT divide by S
    check compute_supernode_proposer_score(s0[]) ==
      calculate_committee_fraction(
        Gwei(numVals.uint64 * 32_000_000_000'u64), PROPOSER_SCORE_BOOST)
    check compute_supernode_sampling_margin(s0[], Slot(1), Slot(2)) == 0.Gwei

    var cache: StateCache
    let comm1 = get_beacon_committee(s0[], Slot(1), 0'u64, cache)
    check comm1.len > 0
    let v0 = comm1[0]
    let d1 = AttestationData(
      slot: Slot(1),
      index: 0'u64,
      beacon_block_root: r1,
      source: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      target: Checkpoint(epoch: GENESIS_EPOCH, root: r0))
    let att1 = PqDasSingleAttestation(
      committee_index: 0'u64,
      attester_index: v0.uint64,
      data: d1,
      signature: default(ConsensusSignature))
    let res1 = on_supernode_single_attestation(fcr, att1, skipSigVerify = true)
    check:
      res1.isOk
      res1.get.isNone
      fcr.store.latest_messages.len == 0 # canonical Store untouched!
      fcr.gossip_latest_messages.len == 1

    # Equivocating vote in same epoch produces on-chain AttesterSlashing
    let dEquiv = AttestationData(
      slot: Slot(1),
      index: 0'u64,
      beacon_block_root: r1Alt,
      source: Checkpoint(epoch: GENESIS_EPOCH, root: r0),
      target: Checkpoint(epoch: GENESIS_EPOCH, root: r0))
    let attEquiv = PqDasSingleAttestation(
      committee_index: 0'u64,
      attester_index: v0.uint64,
      data: dEquiv,
      signature: default(ConsensusSignature))
    let res2 = on_supernode_single_attestation(fcr, attEquiv, skipSigVerify = true)
    check:
      res2.isOk
      res2.get.isSome
      v0 in fcr.gossip_equivocating_indices
      fcr.store.latest_messages.len == 0

    # Safe execution block hash comes from confirmed block's parent_block_hash
    on_supernode_fast_confirmation(fcr)
    check get_supernode_safe_execution_block_hash(fcr) == ZERO_HASH
