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
  stew/byteutils,
  ../beacon_chain/spec/[crypto, forks, signatures],
  ../beacon_chain/spec/eth2_apis/eth2_rest_json_serialization

proc jsonRoundTrip[T](val: T): bool =
  try:
    let encoded = RestJson.encode(val)
    let decoded = RestJson.decode(encoded, T)
    decoded == val
  except CatchableError:
    false

proc sszRoundTrip[T](val: T): bool =
  try:
    let encoded = SSZ.encode(val)
    let decoded = SSZ.decode(encoded, T)
    decoded == val
  except CatchableError:
    false

proc sszRoundTripRef[T](val: ref T): bool =
  try:
    let encoded = SSZ.encode(val[])
    let decoded = (ref T)()
    readSszBytes(encoded, decoded[], updateRoot = false)
    decoded[] == val[]
  except CatchableError:
    false

proc jsonRoundTripRef[T](val: ref T): bool =
  try:
    let encoded = RestJson.encode(val[])
    let decoded = (ref T)()
    decoded[] = RestJson.decode(encoded, T)
    decoded[] == val[]
  except CatchableError:
    false

suite "PQ-DAS types, config, and dual crypto":
  test "ConsensusFork ordering and config defaults":
    var cfg = defaultRuntimeConfig
    check:
      ConsensusFork.PqDas > ConsensusFork.Izar
      ConsensusFork.init("pq_das") == Opt.some(ConsensusFork.PqDas)
      cfg.PQ_DAS_FORK_EPOCH == FAR_FUTURE_EPOCH
      cfg.BLS_HAIRCUT_FLOOR_BPS == 6000'u64
      cfg.PQ_ACTIVATION_DELAY_EPOCHS == 2'u64
      cfg.SUBNETS_PER_NODE_PQ_DAS == 4'u64
      cfg.LEAN_NODE_DECOY_SUBNETS == 2'u64
      PQ_DAS_SUBNET_COUNT == 128'u64
      ATTESTATION_SUBNET_PREFIX_BITS_PQ_DAS == 7'u64
      not hasSyncCommittees(ConsensusFork.PqDas)
      lcDataForkAtConsensusFork(ConsensusFork.PqDas) == LightClientDataFork.None

    cfg.PQ_DAS_FORK_EPOCH = 10.Epoch
    check:
      cfg.consensusForkAtEpoch(9.Epoch) == ConsensusFork.Phase0
      cfg.consensusForkAtEpoch(10.Epoch) == ConsensusFork.PqDas
      cfg.forkVersionAtEpoch(10.Epoch) == cfg.PQ_DAS_FORK_VERSION

  test "get_bls_effective_balance_factor_bps curve":
    var cfg = defaultRuntimeConfig
    check cfg.get_bls_effective_balance_factor_bps(100.Epoch) == 10000'u64

    cfg.PQ_DAS_FORK_EPOCH = 100.Epoch
    cfg.BLS_HAIRCUT_START_DELAY_EPOCHS = 0'u64
    cfg.BLS_HAIRCUT_DURATION_EPOCHS = 4725'u64
    cfg.BLS_HAIRCUT_FLOOR_BPS = 6000'u64
    check:
      cfg.get_bls_effective_balance_factor_bps(99.Epoch) == 10000'u64
      cfg.get_bls_effective_balance_factor_bps(100.Epoch) == 10000'u64
      cfg.get_bls_effective_balance_factor_bps(101.Epoch) == 10000'u64
      cfg.get_bls_effective_balance_factor_bps(102.Epoch) == 9999'u64
      cfg.get_bls_effective_balance_factor_bps(100.Epoch + 4725) == 6000'u64
      cfg.get_bls_effective_balance_factor_bps(100.Epoch + 10000) == 6000'u64

    cfg.BLS_HAIRCUT_START_DELAY_EPOCHS = 5'u64
    cfg.BLS_HAIRCUT_DURATION_EPOCHS = 0'u64
    check:
      cfg.get_bls_effective_balance_factor_bps(105.Epoch) == 10000'u64
      cfg.get_bls_effective_balance_factor_bps(106.Epoch) == 6000'u64

  test "EIP-8483 request sizes (148B validator, 108B builder)":
    check:
      fixedPortionSize(pq_das.ValidatorPQRegistrationRequest) == 148
      fixedPortionSize(pq_das.BuilderPQRegistrationRequest) == 108
      sizeof(pq_das.MetaDataV4) > 0

  test "SSZ and JSON roundtrips for PQ-DAS containers":
    let state = (ref pq_das.BeaconState)(
      slot: 12.Slot,
      audited_slots: emptyAuditedSlots(),
      previous_round_target_votes: RoundTargetVotes(BitSeq.init(4)),
      current_round_target_votes: RoundTargetVotes(BitSeq.init(4)),
      current_ffg_round: 1'u64,
      current_round_start_epoch: 1.Epoch)
    let
      sigBls = toConsensusSignature(default(ValidatorSig))
      sigXmss = toConsensusSignature(default(XMSSSignature))
      sigEmpty = default(ConsensusSignature)
      randaoBls = toRandaoReveal(default(ValidatorSig))
      randaoVrf = toRandaoReveal(default(VRFProofArray))
      singleAtt = PqDasSingleAttestation(
        committee_index: 3'u64,
        attester_index: 7'u64,
        signature: sigXmss)
      att = pq_das.Attestation(
        aggregation_bits: BitSeq.init(4),
        signature: @[sigBls, sigXmss])
      meta = pq_das.MetaDataV4(seq_number: 5'u64, custody_group_count: 4'u64)

    check:
      sigBls.len == 96
      sigXmss.len == 2264
      sigEmpty.len == 0
      randaoBls.len == 96
      randaoVrf.len == 1320
      sszRoundTrip(sigBls)
      sszRoundTrip(sigXmss)
      sszRoundTrip(sigEmpty)
      sszRoundTrip(randaoBls)
      sszRoundTrip(randaoVrf)
      sszRoundTrip(singleAtt)
      sszRoundTrip(att)
      sszRoundTrip(meta)
      sszRoundTripRef(state)
      hash_tree_root(state[]) != ZERO_HASH
      jsonRoundTrip(singleAtt)
      jsonRoundTrip(att)
      jsonRoundTrip(pq_das.BeaconBlockBody(randao_reveal: randaoVrf))
      jsonRoundTripRef(state)
      jsonRoundTrip(meta)

  test "Dual-mode BLS, leanXMSS, VRF, and voluntary exit signing/verification":
    var cfg = defaultRuntimeConfig
    cfg.PQ_DAS_FORK_EPOCH = 0.Epoch
    const
      leaves: XMSSLeafRange = (0'u32, 127'u32)
    var blsSeed = eth2digest("pq-das-bls-priv".toBytes)
    blsSeed.data[0] = (blsSeed.data[0] and 0x3f'u8) or 1'u8
    blsSeed.data[31] = (blsSeed.data[31] and 0x3f'u8) or 1'u8
    let
      blsPriv = ValidatorPrivKey.fromRaw(blsSeed.data).expect("bls priv")
      blsPub = blsPriv.toPubKey().toPubKey()
      xmssSeed = eth2digest("pq-das-xmss-seed".toBytes)
      xmssKey = newXMSSSecretKey(xmssSeed.data, leaves).expect("xmss key")
      vrfSeed = eth2digest("pq-das-vrf-seed".toBytes)
      vrfKeys = newVrfKeys([vrfSeed.data], leaves, threads = 1)
      vrfKey = vrfKeys[0].expect("vrf key")
      fork = cfg.pqDasFork()
      gvr = eth2digest("pq-das-gvr".toBytes)

    let state = (ref pq_das.BeaconState)(
      slot: 0.Slot,
      fork: fork,
      genesis_validators_root: gvr,
      audited_slots: emptyAuditedSlots())
    check:
      state[].validators.add PqDasValidator(
        pubkeyData: HashedValidatorPubKey.init(blsPub),
        effective_balance: 32_000_000_000.Gwei,
        activation_epoch: GENESIS_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        pq_pubkey: xmssKey.pubkey,
        vrf_root: vrfKey.root,
        pq_activation_epoch: 2.Epoch)

    let attData = AttestationData(slot: 0.Slot, index: 0'u64)
    let blsAttSig = get_pq_das_attestation_signature(fork, gvr, attData, blsPriv)
    let xmssAttSig = get_pq_das_attestation_signature(
      fork, gvr, attData, xmssKey, 1'u64).expect("xmss att sig")
    check:
      verify_validator_signature(state[], 0, 0.Epoch, attData, DOMAIN_BEACON_ATTESTER, blsAttSig)
      not verify_validator_signature(state[], 0, 0.Epoch, attData, DOMAIN_BEACON_ATTESTER, xmssAttSig)
      verify_validator_signature(state[], 0, 2.Epoch, attData, DOMAIN_BEACON_ATTESTER, xmssAttSig)
      not verify_validator_signature(state[], 0, 2.Epoch, attData, DOMAIN_BEACON_ATTESTER, blsAttSig)

    # Voluntary exit: legacy BLS uses CAPELLA_FORK_VERSION; PQ-active uses PQ_DAS_FORK_VERSION
    let exitMsg = VoluntaryExit(epoch: 0.Epoch, validator_index: 0'u64)
    let blsExit = PqDasSignedVoluntaryExit(
      message: exitMsg,
      signature: get_pq_das_voluntary_exit_signature(cfg, gvr, exitMsg, blsPriv))
    let xmssExit = PqDasSignedVoluntaryExit(
      message: exitMsg,
      signature: get_pq_das_voluntary_exit_signature(
        cfg, gvr, exitMsg, xmssKey, 2'u64).expect("xmss exit sig"))
    state[].slot = 0.Slot
    check:
      verify_voluntary_exit_signature(cfg, state[], blsExit)
      not verify_voluntary_exit_signature(cfg, state[], xmssExit)
    state[].slot = (2.Epoch).start_slot
    check:
      verify_voluntary_exit_signature(cfg, state[], xmssExit)
      not verify_voluntary_exit_signature(cfg, state[], blsExit)

    # VRF proof verification
    let vrfProof = vrfKey.proof(5'u64).expect("vrf proof")
    check:
      is_valid_vrf_proof(state[], 0.ValidatorIndex, 5.Slot, vrfProof)
      not is_valid_vrf_proof(state[], 0.ValidatorIndex, 6.Slot, vrfProof)
