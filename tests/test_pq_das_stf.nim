# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  unittest2,
  stew/[byteutils, bitops2],
  ../beacon_chain/validator_bucket_sort,
  ../beacon_chain/spec/[
    beaconstate, crypto, forks, helpers, signatures,
    state_transition, state_transition_block, state_transition_epoch, validator]

proc makeBlsKey(tag: string): tuple[priv: ValidatorPrivKey, pub: ValidatorPubKey] =
  var seed = eth2digest(tag.toBytes)
  seed.data[0] = (seed.data[0] and 0x3f'u8) or 1'u8
  seed.data[31] = (seed.data[31] and 0x3f'u8) or 1'u8
  let priv = ValidatorPrivKey.fromRaw(seed.data).expect("bls priv")
  (priv, priv.toPubKey().toPubKey())

proc makeExecCreds(addrByte: byte, prefix = ETH1_ADDRESS_WITHDRAWAL_PREFIX):
    tuple[creds: Eth2Digest, address: ExecutionAddress] =
  var
    creds: Eth2Digest
    address: ExecutionAddress
  creds.data[0] = prefix
  for i in 0 ..< 20:
    address.data[i] = addrByte
    creds.data[12 + i] = addrByte
  (creds, address)

proc makePqDasConfig(forkEpoch = Epoch(2)): RuntimeConfig =
  result = defaultRuntimeConfig
  result.ALTAIR_FORK_EPOCH = GENESIS_EPOCH
  result.BELLATRIX_FORK_EPOCH = GENESIS_EPOCH
  result.CAPELLA_FORK_EPOCH = GENESIS_EPOCH
  result.DENEB_FORK_EPOCH = GENESIS_EPOCH
  result.ELECTRA_FORK_EPOCH = GENESIS_EPOCH
  result.FULU_FORK_EPOCH = GENESIS_EPOCH
  result.GLOAS_FORK_EPOCH = GENESIS_EPOCH
  result.HEZE_FORK_EPOCH = Epoch(1000)
  result.IZAR_FORK_EPOCH = Epoch(2000)
  result.PQ_DAS_FORK_EPOCH = forkEpoch
  result.SHARD_COMMITTEE_PERIOD = 0'u64

proc makeBasePqDasState(
    cfg: RuntimeConfig, numValidators: int, slot: Slot,
    blsPrivs: var seq[ValidatorPrivKey],
    addrs: var seq[ExecutionAddress]): ref pq_das.HashedBeaconState =
  let res = (ref pq_das.HashedBeaconState)()
  res[].data = pq_das.BeaconState(
    slot: slot,
    fork: cfg.pqDasFork(),
    genesis_validators_root: eth2digest("pq-das-stf-gvr".toBytes),
    latest_block_hash: eth2digest("pq-das-genesis-el".toBytes),
    audited_slots: emptyAuditedSlots(),
    current_ffg_round: 1'u64,
    previous_round_start_epoch: GENESIS_EPOCH,
    current_round_start_epoch: slot.epoch())
  template state: untyped = res[].data
  blsPrivs.setLen(numValidators)
  addrs.setLen(numValidators)
  for i in 0 ..< numValidators:
    let (priv, pub) = makeBlsKey("stf-val-" & $i)
    let (creds, address) = makeExecCreds(byte(0x10 + (i mod 200)))
    blsPrivs[i] = priv
    addrs[i] = address
    add_validator_to_registry(state, pub, creds, 32_000_000_000.Gwei)
    state.validators.mitem(i).activation_eligibility_epoch = GENESIS_EPOCH
    state.validators.mitem(i).activation_epoch = GENESIS_EPOCH
  var cache: StateCache
  for i in 0 ..< int(SLOTS_PER_EPOCH * (MIN_SEED_LOOKAHEAD + 1)):
    let epoch = slot.epoch() + uint64(i div int(SLOTS_PER_EPOCH))
    let proposers = get_beacon_proposer_indices(state, epoch)
    state.proposer_lookahead[i] = proposers[i mod int(SLOTS_PER_EPOCH)].get.uint64
  for i in 0 ..< state.ptc_window.len:
    let pSlot = (if slot.epoch() > 0: (slot.epoch() - 1).start_slot() else: GENESIS_SLOT) + uint64(i)
    var j = 0
    for idx in compute_ptc(state, pSlot, cache):
      state.ptc_window.data[i].data[j] = idx.uint64
      inc j
  state.latest_block_header = BeaconBlockHeader(
    slot: (if slot > 0: slot - 1 else: GENESIS_SLOT),
    parent_root: ZERO_HASH,
    state_root: ZERO_HASH)
  state.latest_execution_payload_bid = gloas.ExecutionPayloadBid(
    block_hash: state.latest_block_hash,
    slot: state.latest_block_header.slot,
    builder_index: BUILDER_INDEX_SELF_BUILD,
    execution_requests_root:
      if state.latest_block_header.slot.epoch < cfg.PQ_DAS_FORK_EPOCH:
        hash_tree_root(default(gloas.ExecutionRequests))
      else:
        hash_tree_root(default(pq_das.ExecutionRequests)))
  if slot > 0:
    state.block_roots[(slot - 1) mod SLOTS_PER_HISTORICAL_ROOT] =
      hash_tree_root(state.latest_block_header)
  res[].root = hash_tree_root(state)
  res

proc makeSelfBuildBid(
    state: pq_das.BeaconState, blockHashByte: byte): pq_das.SignedExecutionPayloadBid =
  var bh: Eth2Digest
  bh.data[0] = blockHashByte
  bh.data[1] = byte(state.slot.uint64 and 0xff)
  pq_das.SignedExecutionPayloadBid(
    message: gloas.ExecutionPayloadBid(
      parent_block_hash: state.latest_block_hash,
      parent_block_root: state.get_block_root_at_slot(state.slot - 1),
      block_hash: bh,
      prev_randao: get_randao_mix(state, state.slot.epoch()),
      gas_limit: 30_000_000'u64,
      builder_index: BUILDER_INDEX_SELF_BUILD,
      slot: state.slot,
      value: 0.Gwei,
      execution_requests_root: hash_tree_root(default(pq_das.ExecutionRequests))),
    signature: default(ConsensusSignature))

proc signBlsRandao(state: pq_das.BeaconState, priv: ValidatorPrivKey): RandaoReveal =
  toRandaoReveal(get_epoch_signature(
    state.fork, state.genesis_validators_root, state.slot.epoch(), priv))

suite "PQ-DAS v1.1 STF":
  test "Direct Gloas -> PqDas upgrade skips Heze and Izar":
    let cfg = makePqDasConfig(forkEpoch = Epoch(2))
    let gState = (ref gloas.BeaconState)(
      slot: (Epoch(2)).start_slot(),
      fork: cfg.gloasFork(),
      genesis_validators_root: eth2digest("upg-gvr".toBytes),
      latest_block_hash: eth2digest("upg-el".toBytes))
    let numVals = max(8, int(SLOTS_PER_EPOCH))
    for i in 0 ..< numVals:
      let (_, pub) = makeBlsKey("upg-" & $i)
      let (creds, _) = makeExecCreds(byte(0x20 + i))
      check:
        gState[].validators.add Validator(
          pubkeyData: HashedValidatorPubKey.init(pub),
          withdrawal_credentials: creds,
          effective_balance: 32_000_000_000.Gwei,
          activation_epoch: GENESIS_EPOCH,
          exit_epoch: FAR_FUTURE_EPOCH,
          withdrawable_epoch: FAR_FUTURE_EPOCH)
        gState[].balances.add 32_000_000_000.Gwei
        gState[].inactivity_scores.add 0'u64
      gState[].previous_epoch_participation.add ParticipationFlags(0x07)
      gState[].current_epoch_participation.add ParticipationFlags(0x07)
    for i in 0 ..< gState[].proposer_lookahead.len:
      gState[].proposer_lookahead[i] = uint64(i mod numVals)
    for i in 0 ..< gState[].ptc_window.len:
      for j in 0 ..< int(PTC_SIZE):
        gState[].ptc_window.data[i].data[j] = uint64(j mod numVals)
    gState[].builders.add gloas.Builder(
      pubkey: makeBlsKey("upg-builder-0").pub,
      version: PAYLOAD_BUILDER_VERSION,
      execution_address: makeExecCreds(0x99).address,
      balance: 10_000_000_000.Gwei,
      deposit_epoch: GENESIS_EPOCH,
      withdrawable_epoch: FAR_FUTURE_EPOCH)
    gState[].justification_bits = JustificationBits(0b1111)

    let forked = (ref ForkedHashedBeaconState)(
      kind: ConsensusFork.Gloas,
      gloasData: gloas.HashedBeaconState(
        data: gState[], root: hash_tree_root(gState[])))
    var cache: StateCache
    check maybeUpgradeState(cfg, forked[], cache).isOk
    check:
      forked[].kind == ConsensusFork.PqDas
      forked[].pqDasData.data.fork.current_version == cfg.PQ_DAS_FORK_VERSION
      forked[].pqDasData.data.fork.previous_version == cfg.GLOAS_FORK_VERSION
      forked[].pqDasData.data.proposer_lookahead == gState[].proposer_lookahead
      forked[].pqDasData.data.justification_bits == default(JustificationBits)
      forked[].pqDasData.data.current_ffg_round == 1'u64
      forked[].pqDasData.data.current_round_start_epoch == Epoch(2)
      forked[].pqDasData.data.validators.len == numVals
      forked[].pqDasData.data.validators.item(0).pq_activation_epoch == FAR_FUTURE_EPOCH
      forked[].pqDasData.data.validators.item(0).pq_pubkey == default(XMSSPubkey)
      forked[].pqDasData.data.builders.item(0).pq_activation_epoch == FAR_FUTURE_EPOCH
      forked[].pqDasData.data.previous_epoch_participation[0] == ParticipationFlags(0)
      forked[].pqDasData.data.current_round_target_votes.len == numVals
      forked[].pqDasData.data.previous_round_target_votes.len == numVals
      forked[].pqDasData.data.ptc_window.data[0].data.len == int(PTC_SIZE_PQ_DAS)
      forked[].pqDasData.data.ptc_window.data[0].data[0] == 0'u64

  test "v1.1 linear BLS EB haircut (100% -> 60%) and reset on PQ activation":
    var cfg = makePqDasConfig(forkEpoch = Epoch(10))
    cfg.BLS_HAIRCUT_START_DELAY_EPOCHS = 0'u64
    cfg.BLS_HAIRCUT_DURATION_EPOCHS = 100'u64
    cfg.BLS_HAIRCUT_FLOOR_BPS = 6000'u64

    var
      blsPrivs: seq[ValidatorPrivKey]
      addrs: seq[ExecutionAddress]
    let hState = makeBasePqDasState(
      cfg, max(4, int(SLOTS_PER_EPOCH)), (Epoch(10)).start_slot(), blsPrivs, addrs)
    template s: untyped = hState[].data

    # Validator 1 is already PQ-active at fork
    s.validators.mitem(1).pq_activation_epoch = Epoch(10)
    # Validator 2 activates PQ at epoch 111 (bypasses upward hysteresis)
    s.validators.mitem(2).pq_activation_epoch = Epoch(111)

    # At fork epoch (next_epoch = 10): 100% -> no drop
    s.slot = (Epoch(9)).start_slot() + SLOTS_PER_EPOCH - 1
    process_effective_balance_updates(cfg, s)
    check:
      s.validators.item(0).effective_balance == 32_000_000_000.Gwei
      s.validators.item(1).effective_balance == 32_000_000_000.Gwei

    # At midpoint (next_epoch = 60, elapsed = 50 -> 80% = 25.6 ETH -> 25 ETH)
    s.slot = (Epoch(59)).start_slot() + SLOTS_PER_EPOCH - 1
    process_effective_balance_updates(cfg, s)
    check:
      s.validators.item(0).effective_balance == 25_000_000_000.Gwei
      s.validators.item(1).effective_balance == 32_000_000_000.Gwei
      s.validators.item(2).effective_balance == 25_000_000_000.Gwei

    # At floor (next_epoch = 110, elapsed = 100 -> 60% = 19.2 ETH -> 19 ETH)
    s.slot = (Epoch(109)).start_slot() + SLOTS_PER_EPOCH - 1
    process_effective_balance_updates(cfg, s)
    check:
      s.validators.item(0).effective_balance == 19_000_000_000.Gwei
      s.validators.item(1).effective_balance == 32_000_000_000.Gwei
      s.validators.item(2).effective_balance == 19_000_000_000.Gwei

    # At next_epoch = 111: validator 2 activates PQ -> snaps back to 32 ETH immediately
    s.slot = (Epoch(110)).start_slot() + SLOTS_PER_EPOCH - 1
    process_effective_balance_updates(cfg, s)
    check:
      s.validators.item(0).effective_balance == 19_000_000_000.Gwei
      s.validators.item(1).effective_balance == 32_000_000_000.Gwei
      s.validators.item(2).effective_balance == 32_000_000_000.Gwei

    # Verify upward hysteresis reset even when delta is tiny (<= 1.25 ETH):
    # Give validator 3 balance 32 ETH, effective_balance 31 ETH, pq_activation_epoch = 112
    s.validators.mitem(3).effective_balance = 31_000_000_000.Gwei
    s.validators.mitem(3).pq_activation_epoch = Epoch(112)
    s.slot = (Epoch(111)).start_slot() + SLOTS_PER_EPOCH - 1
    process_effective_balance_updates(cfg, s)
    check s.validators.item(3).effective_balance == 32_000_000_000.Gwei

    # Ejection remains consciously unmodified at EJECTION_BALANCE (16 ETH)
    s.validators.mitem(0).effective_balance = cfg.EJECTION_BALANCE.Gwei
    var cache: StateCache
    check process_registry_updates(cfg, s, cache).isOk
    check s.validators.item(0).exit_epoch != FAR_FUTURE_EPOCH

  test "Live 0x05/0x06 PQ registration, EIP-8365 drop, and PQ-native deposits":
    let cfg = makePqDasConfig(forkEpoch = Epoch(2))
    var
      blsPrivs: seq[ValidatorPrivKey]
      addrs: seq[ExecutionAddress]
    let hState = makeBasePqDasState(
      cfg, max(4, int(SLOTS_PER_EPOCH)), (Epoch(2)).start_slot(), blsPrivs, addrs)
    template s: untyped = hState[].data
    s.finalized_checkpoint = Checkpoint(epoch: Epoch(2))

    # Add a builder
    let (_, bPub) = makeBlsKey("stf-builder-0")
    let bAddr = makeExecCreds(0x88).address
    let bIdx = add_builder_to_registry(
      s, bPub, PAYLOAD_BUILDER_VERSION, bAddr, 20_000_000_000.Gwei, s.slot)
    check bIdx == 0.BuilderIndex

    let bsv = sortValidatorBuckets(s.validators.asSeq)
    let bsb = sortValidatorBuckets(s.builders.asSeq)

    var pqDataVal: heze.Bytes80
    for i in 0 ..< 40:
      pqDataVal.data[i] = byte(0x51 + i mod 10)
      pqDataVal.data[40 + i] = byte(0x71 + i mod 10)

    # Wrong source address ignored
    process_validator_pq_registration_request(cfg, s, bsv[],
      pq_das.ValidatorPQRegistrationRequest(
        source_address: makeExecCreds(0xff).address,
        validator_pubkey: s.validators.item(0).pubkey,
        pq_data: pqDataVal))
    check s.validators.item(0).pq_activation_epoch == FAR_FUTURE_EPOCH

    # Valid 0x05 registration activates at epoch + PQ_ACTIVATION_DELAY_EPOCHS
    process_validator_pq_registration_request(cfg, s, bsv[],
      pq_das.ValidatorPQRegistrationRequest(
        source_address: addrs[0],
        validator_pubkey: s.validators.item(0).pubkey,
        pq_data: pqDataVal))
    check s.validators.item(0).pq_activation_epoch == Epoch(4)

    # Duplicate pq_pubkey rejected
    process_validator_pq_registration_request(cfg, s, bsv[],
      pq_das.ValidatorPQRegistrationRequest(
        source_address: addrs[1],
        validator_pubkey: s.validators.item(1).pubkey,
        pq_data: pqDataVal))
    check s.validators.item(1).pq_activation_epoch == FAR_FUTURE_EPOCH

    # Valid 0x06 builder registration
    var pqDataBld: heze.Bytes40
    for i in 0 ..< 40:
      pqDataBld.data[i] = byte(0x61 + i mod 10)
    process_builder_pq_registration_request(cfg, s, bsb[],
      pq_das.BuilderPQRegistrationRequest(
        source_address: bAddr,
        builder_pubkey: bPub,
        pq_data: pqDataBld))
    check s.builders.item(0).pq_activation_epoch == Epoch(4)

    # Pending deposits: 0x00 dropped (EIP-8365); PQ-native activates at GENESIS_EPOCH
    var pqDepositPub: ValidatorPubKey
    var pqDepositSig: ValidatorSig
    for i in 0 ..< 40:
      pqDepositPub.blob[8 + i] = byte(0x90 + i mod 7)
      pqDepositSig.blob[i] = byte(0x80 + i mod 7)
    let blsCreds = makeExecCreds(0xaa, BLS_WITHDRAWAL_PREFIX).creds
    let eth1Creds = makeExecCreds(0xbb, ETH1_ADDRESS_WITHDRAWAL_PREFIX).creds
    s.pending_deposits.add PendingDeposit(
      pubkey: makeBlsKey("drop-bls-0x00").pub,
      withdrawal_credentials: blsCreds,
      amount: 32_000_000_000.Gwei,
      slot: s.slot)
    s.pending_deposits.add PendingDeposit(
      pubkey: pqDepositPub,
      withdrawal_credentials: eth1Creds,
      amount: 32_000_000_000.Gwei,
      signature: pqDepositSig,
      slot: s.slot)
    var cache: StateCache
    let beforeLen = s.validators.len
    check process_pending_deposits(cfg, s, cache).isOk
    check:
      s.validators.len == beforeLen + 1
      s.validators.item(beforeLen).pq_activation_epoch == GENESIS_EPOCH
      s.validators.item(beforeLen).pubkey == pqDepositPub

    # PQ-native builder deposit
    var bsbMut = sortValidatorBuckets(s.builders.asSeq)
    var pqBldDepPub: ValidatorPubKey
    for i in 0 ..< 40:
      pqBldDepPub.blob[8 + i] = byte(0x41 + i mod 5)
    process_builder_deposit_request(cfg, s, bsbMut[],
      gloas.BuilderDepositRequest(
        pubkey: pqBldDepPub,
        withdrawal_credentials: makeExecCreds(0xcc, BUILDER_WITHDRAWAL_PREFIX).creds,
        amount: 5_000_000_000.Gwei))
    check:
      s.builders.len == 2
      s.builders.item(1).pq_activation_epoch == GENESIS_EPOCH

  test "Dual-mode block proposal, VRF RANDAO, secret audit & strict inclusion_delay == 1":
    let cfg = makePqDasConfig(forkEpoch = Epoch(2))
    var
      blsPrivs: seq[ValidatorPrivKey]
      addrs: seq[ExecutionAddress]
    let startSlot = (Epoch(2)).start_slot()
    let hState = makeBasePqDasState(
      cfg, max(16, int(SLOTS_PER_EPOCH)), startSlot, blsPrivs, addrs)
    const leaves: XMSSLeafRange = (0'u32, 127'u32)
    let
      xmssSeed = eth2digest("stf-xmss-seed".toBytes)
      xmssKey = newXMSSSecretKey(xmssSeed.data, leaves).expect("xmss key")
      vrfSeed = eth2digest("stf-vrf-seed".toBytes)
      vrfKey = newVrfKeys([vrfSeed.data], leaves, threads = 1)[0].expect("vrf key")

    var cache: StateCache
    let p0 = get_beacon_proposer_index(hState[].data, cache).get
    # Advance to startSlot + 1 so startSlot is auditable
    hState[].data.slot = startSlot + 1
    let p1 = get_beacon_proposer_index(hState[].data, cache).get
    # Keep p1 as BLS for block 1
    hState[].data.slot = startSlot
    let randao0 = signBlsRandao(hState[].data, blsPrivs[p0.int])
    let bid0 = makeSelfBuildBid(hState[].data, 0x01)
    let blck0Res = makeBeaconBlock(
      cfg, hState[], cache, p0, randao0, default(Eth1Data), default(GraffitiBytes),
      @[], @[], default(PqDasBeaconBlockValidatorChanges), bid0,
      default(pq_das.ExecutionRequests), {})
    if blck0Res.isErr:
      echo "blck0Res err: ", blck0Res.error
    check blck0Res.isOk

    # Process slot startSlot -> startSlot + 1 and upgrade p1 to PQ
    var info: ForkedEpochInfo
    let fState = (ref ForkedHashedBeaconState)(kind: ConsensusFork.PqDas, pqDasData: hState[])
    check process_slots(cfg, fState[], startSlot + 1, cache, info, {}).isOk
    fState[].pqDasData.data.validators.mitem(p1.int).pq_pubkey = xmssKey.pubkey
    fState[].pqDasData.data.validators.mitem(p1.int).vrf_root = vrfKey.root
    fState[].pqDasData.data.validators.mitem(p1.int).pq_activation_epoch = Epoch(2)
    fState[].pqDasData.root = hash_tree_root(fState[].pqDasData.data)

    # Check target root captured at slot 0 of round
    check fState[].pqDasData.data.current_round_target_root != ZERO_HASH

    # Build a valid PQ block at startSlot + 1 using VRF proof
    let vrfProof = vrfKey.proof((startSlot + 1).uint64).expect("vrf proof")
    let randao1 = toRandaoReveal(vrfProof)
    let bid1 = makeSelfBuildBid(fState[].pqDasData.data, 0x02)
    let auditSeed = get_proposer_audit_seed(
      fState[].pqDasData.data, p1,
      pq_das.BeaconBlockBody(randao_reveal: randao1))
    let auditedCommittee = compute_audited_committee_index(
      auditSeed, startSlot, get_committee_count_per_slot(fState[].pqDasData.data, Epoch(2), cache))
    let committee = get_beacon_committee(fState[].pqDasData.data, startSlot, auditedCommittee, cache)
    check committee.len > 0

    let attData = AttestationData(
      slot: startSlot,
      index: 0'u64,
      beacon_block_root: fState[].pqDasData.data.get_block_root_at_slot(startSlot),
      source: fState[].pqDasData.data.current_justified_checkpoint,
      target: Checkpoint(
        epoch: Epoch(2),
        root: fState[].pqDasData.data.current_round_target_root))
    var aggBits = BitSeq.init(committee.len)
    aggBits.setBit(0)
    let attesterIdx = committee[0]
    let attSig =
      if attesterIdx == p1:
        get_pq_das_attestation_signature(
          fState[].pqDasData.data.fork, fState[].pqDasData.data.genesis_validators_root,
          attData, xmssKey, 0'u64).expect("xmss att")
      else:
        get_pq_das_attestation_signature(
          fState[].pqDasData.data.fork, fState[].pqDasData.data.genesis_validators_root,
          attData, blsPrivs[attesterIdx.int])
    var cBits: pq_das.CommitteeBits
    cBits.setBit(auditedCommittee.int)
    let att = pq_das.Attestation(
      aggregation_bits: aggBits,
      data: attData,
      signature: @[attSig],
      committee_bits: cBits)

    let tmpState = (ref pq_das.HashedBeaconState)()
    tmpState[] = fState[].pqDasData
    let blck1Res = makeBeaconBlock(
      cfg, tmpState[], cache, p1, randao1, default(Eth1Data), default(GraffitiBytes),
      @[att], @[], default(PqDasBeaconBlockValidatorChanges), bid1,
      default(pq_das.ExecutionRequests), {})
    if blck1Res.isErr:
      echo "blck1Res err: ", blck1Res.error
    check blck1Res.isOk

    # Reject non-audited slot (inclusion_delay == 2) when advancing to startSlot + 2
    let fState2 = (ref ForkedHashedBeaconState)()
    fState2[] = fState[]
    check process_slots(cfg, fState2[], startSlot + 2, cache, info, {}).isOk
    let staleBid = makeSelfBuildBid(fState2[].pqDasData.data, 0x03)
    let p2 = get_beacon_proposer_index(fState2[].pqDasData.data, cache).get
    let randao2 =
      if p2 == p1:
        toRandaoReveal(vrfKey.proof((startSlot + 2).uint64).expect("vrf2"))
      else:
        signBlsRandao(fState2[].pqDasData.data, blsPrivs[p2.int])
    let staleState = (ref pq_das.HashedBeaconState)()
    staleState[] = fState2[].pqDasData
    check makeBeaconBlock(
      cfg, staleState[], cache, p2, randao2, default(Eth1Data), default(GraffitiBytes),
      @[att], @[], default(PqDasBeaconBlockValidatorChanges), staleBid,
      default(pq_das.ExecutionRequests), {}).isErr

  test "3-clause slashing predicate and dual-mode voluntary exit":
    let cfg = makePqDasConfig(forkEpoch = Epoch(2))
    var
      blsPrivs: seq[ValidatorPrivKey]
      addrs: seq[ExecutionAddress]
    let startSlot = (Epoch(2)).start_slot()
    var hState = makeBasePqDasState(
      cfg, max(8, int(SLOTS_PER_EPOCH)), startSlot, blsPrivs, addrs)
    const leaves: XMSSLeafRange = (0'u32, 31'u32)
    let xmssKey = newXMSSSecretKey(
      eth2digest("exit-xmss".toBytes).data, leaves).expect("xmss")

    let r1 = eth2digest("r1".toBytes)
    let r2 = eth2digest("r2".toBytes)
    let d1 = AttestationData(
      slot: startSlot, beacon_block_root: r1,
      source: Checkpoint(epoch: Epoch(1), root: r1),
      target: Checkpoint(epoch: Epoch(2), root: r1))
    # Honest multi-epoch re-vote (different epoch, same source & target) -> NOT slashable!
    let dReVote = AttestationData(
      slot: startSlot + SLOTS_PER_EPOCH, beacon_block_root: r1,
      source: Checkpoint(epoch: Epoch(1), root: r1),
      target: Checkpoint(epoch: Epoch(2), root: r1))
    # Same-epoch equivocation -> slashable!
    let dSameEpoch = AttestationData(
      slot: startSlot + 1, beacon_block_root: r2,
      source: Checkpoint(epoch: Epoch(1), root: r1),
      target: Checkpoint(epoch: Epoch(2), root: r1))
    # FFG double vote (different epoch, conflicting target root) -> slashable!
    let dDouble = AttestationData(
      slot: startSlot + SLOTS_PER_EPOCH, beacon_block_root: r2,
      source: Checkpoint(epoch: Epoch(1), root: r1),
      target: Checkpoint(epoch: Epoch(2), root: r2))
    # Surround vote -> slashable!
    let dSurround = AttestationData(
      slot: startSlot + 2 * SLOTS_PER_EPOCH, beacon_block_root: r2,
      source: Checkpoint(epoch: Epoch(0), root: r1),
      target: Checkpoint(epoch: Epoch(3), root: r2))
    check:
      not is_slashable_attestation_data_pq_das(d1, d1)
      not is_slashable_attestation_data_pq_das(d1, dReVote)
      is_slashable_attestation_data_pq_das(d1, dSameEpoch)
      is_slashable_attestation_data_pq_das(d1, dDouble)
      is_slashable_attestation_data_pq_das(dSurround, d1)

    # Dual-mode voluntary exit
    template s: untyped = hState[].data
    let exitMsg0 = VoluntaryExit(epoch: Epoch(2), validator_index: 0'u64)
    let blsExit = PqDasSignedVoluntaryExit(
      message: exitMsg0,
      signature: get_pq_das_voluntary_exit_signature(
        cfg, s.genesis_validators_root, exitMsg0, blsPrivs[0]))
    check check_voluntary_exit(cfg, s, blsExit, {}).isOk

    s.validators.mitem(1).pq_pubkey = xmssKey.pubkey
    s.validators.mitem(1).pq_activation_epoch = Epoch(2)
    let exitMsg1 = VoluntaryExit(epoch: Epoch(2), validator_index: 1'u64)
    let badBlsExit = PqDasSignedVoluntaryExit(
      message: exitMsg1,
      signature: get_pq_das_voluntary_exit_signature(
        cfg, s.genesis_validators_root, exitMsg1, blsPrivs[1]))
    let goodXmssExit = PqDasSignedVoluntaryExit(
      message: exitMsg1,
      signature: get_pq_das_voluntary_exit_signature(
        cfg, s.genesis_validators_root, exitMsg1, xmssKey, 0'u64).expect("xmss exit"))
    check:
      check_voluntary_exit(cfg, s, badBlsExit, {}).isErr
      check_voluntary_exit(cfg, s, goodXmssExit, {}).isOk

  test "Cumulative FFG round finalization, S-scaled rewards, slashed 1x & builder payment":
    let cfg = makePqDasConfig(forkEpoch = Epoch(2))
    var
      blsPrivs: seq[ValidatorPrivKey]
      addrs: seq[ExecutionAddress]
    let startSlot = (Epoch(3)).start_slot()
    let numVals = max(8, int(SLOTS_PER_EPOCH))
    let hState = makeBasePqDasState(cfg, numVals, startSlot, blsPrivs, addrs)
    template s: untyped = hState[].data
    var cache: StateCache

    let tRoot = eth2digest("round-target".toBytes)
    s.current_ffg_round = 2'u64
    s.previous_round_start_epoch = Epoch(2)
    s.current_round_start_epoch = Epoch(3)
    s.previous_round_target_root = tRoot
    s.current_round_target_root = tRoot
    s.current_justified_checkpoint = Checkpoint(epoch: Epoch(2), root: tRoot)
    s.current_justified_round = 1'u64
    s.justification_bits = JustificationBits(0b01)

    # Mark 3/4 of validators voting for target (>= 2/3)
    for i in 0 ..< (numVals * 3) div 4:
      s.current_round_target_votes.setBit(i)
    process_justification_and_finalization(s, cache)
    check:
      s.current_justified_round == 2'u64
      s.finalized_round == 1'u64
      s.current_ffg_round == 3'u64
      s.current_round_start_epoch == Epoch(4)

    # Audited-only S-scaled rewards and slashed 1x penalty
    s.validators.mitem(7).slashed = true
    s.validators.mitem(7).withdrawable_epoch = Epoch(100)
    let comm = get_beacon_committee(s, (Epoch(2)).start_slot(), 0'u64, cache)
    s.audited_slots[0] = AuditedSlot(
      slot: (Epoch(2)).start_slot(),
      committee_index: 0'u64,
      committee_count: 4'u64,
      audited: true)
    if comm.len > 0:
      s.previous_epoch_participation[comm[0]] = ParticipationFlags(0x07)
    let (rSrc, pSrc) = get_flag_index_deltas(cfg, s, TIMELY_SOURCE_FLAG_INDEX, cache)
    if comm.len > 0 and not s.validators.item(comm[0]).slashed:
      check rSrc[comm[0].int] > 0.Gwei
    check pSrc[7] > 0.Gwei
    let (rUnAud, _) = get_flag_index_deltas(cfg, s, TIMELY_HEAD_FLAG_INDEX, cache)
    check rUnAud[7] == 0.Gwei

    # Post-fork builder payment settled at 60% of audited committee balance
    let commBal = get_total_balance(s, comm)
    let quorum = Gwei((commBal.uint64 * BUILDER_PAYMENT_THRESHOLD_NUMERATOR) div
      BUILDER_PAYMENT_THRESHOLD_DENOMINATOR)
    s.builder_pending_payments[0] = BuilderPendingPayment(
      weight: quorum,
      withdrawal: BuilderPendingWithdrawal(
        fee_recipient: addrs[0],
        amount: 1_000_000_000.Gwei,
        builder_index: 0'u64))
    check process_builder_pending_payments(cfg, s, cache).isOk
    check s.builder_pending_withdrawals.len == 1
