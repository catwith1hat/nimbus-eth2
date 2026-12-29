# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Types specific to PQ-DAS (Post-Quantum Distributed Attestation Sampling)
# branched directly on top of Gloas.
#
# Dual-mode BLS / leanXMSS signatures are stored in `ConsensusSignature`
# (`ByteList[XMSS_SIGNATURE_SIZE]`), and proposer RANDAO reveals in
# `RandaoReveal` (`ByteList[VRF_PROOF_SIZE]`).

{.experimental: "notnil".}

import
  std/typetraits,
  ./[phase0, base, bellatrix, electra, fulu],
  chronicles,
  json_serialization,
  stew/[byteutils, bitops2],
  ssz_serialization/[codec, merkleization, proofs],
  ssz_serialization/types as sszTypes,
  ../[digest, ssz_codec, xmss, pq_vrf],
  kzg4844/[kzg, kzg_abi]

from ./altair import ParticipationFlags, TIMELY_TARGET_WEIGHT
from ./capella import HistoricalSummary, Withdrawal
from ./deneb import Blobs
from ./gloas import
  AggregationBits, AttestingIndices,
  BuilderDepositRequests, BuilderExitRequests, BuilderPendingPayment,
  BuilderPendingWithdrawal, ConsolidationRequests, DepositRequests,
  EpochParticipationFlags, ExecutionPayload, ExecutionPayloadBid,
  InactivityScores, KzgCommitments, PayloadAttestationData,
  ProposerPreferences, SignedBLSToExecutionChangeList, WithdrawalRequests
from ./heze import Bytes40, Bytes80

export json_serialization, base, xmss, pq_vrf, Bytes40, Bytes80

const
  PARTICIPATION_FLAG_WEIGHTS_PQ_DAS*: array[TimelyFlag, uint64] = [
    TIMELY_SOURCE_WEIGHT_PQ_DAS,
    uint64 altair.TIMELY_TARGET_WEIGHT,
    TIMELY_HEAD_WEIGHT_PQ_DAS]

type
  # Unified unaggregated consensus signature:
  # 96B BLS, 2,264B leanXMSS, or 0B for self-built ePBS bids.
  ConsensusSignature* = ByteList[XMSS_SIGNATURE_SIZE]
  ConsensusSignatures* = seq[ConsensusSignature]

  # Proposer RANDAO reveal:
  # 96B BLS signature or 1,320B SSZ-encoded VRFProof.
  RandaoReveal* = ByteList[VRF_PROOF_SIZE]

  # Committee participation bits supporting up to MAX_COMMITTEES_PER_SLOT_PQ_DAS
  CommitteeBits* = BitArray[int(MAX_COMMITTEES_PER_SLOT_PQ_DAS)]

  # https://github.com/ethereum/consensus-specs/blob/pq-das/specs/_features/pq_das/beacon-chain.md#auditedslot
  AuditedSlot* = object
    slot*: Slot
    committee_index*: uint64
    committee_count*: uint64
    audited*: bool

  AuditedSlots* = HashArray[Limit (2 * SLOTS_PER_EPOCH), AuditedSlot]
  RoundTargetVotes* = BitSeq

  # EIP-8483 live EL registration requests (148B validator, 108B builder — no sweep_threshold)
  ValidatorPQRegistrationRequest* = object
    source_address*: ExecutionAddress
    validator_pubkey*: ValidatorPubKey
    pq_data*: Bytes80

  BuilderPQRegistrationRequest* = object
    source_address*: ExecutionAddress
    builder_pubkey*: ValidatorPubKey
    pq_data*: Bytes40

  ValidatorPQRegistrationRequests* = seq[ValidatorPQRegistrationRequest]
  BuilderPQRegistrationRequests* = seq[BuilderPQRegistrationRequest]

  ExecutionRequests* {.sszActiveFields: [1, 1, 1, 1, 1, 1, 1].} = object
    deposits*: DepositRequests
    withdrawals*: WithdrawalRequests
    consolidations*: ConsolidationRequests
    builder_deposits*: BuilderDepositRequests
    builder_exits*: BuilderExitRequests
    validator_pq_registrations*: ValidatorPQRegistrationRequests
    builder_pq_registrations*: BuilderPQRegistrationRequests

  # Hybrid BLS + PQ Validator (keeps 48B BLS pubkey & withdrawal_credentials)
  PqDasValidator* {.sszActiveFields: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1].} = object
    pubkeyData* {.serializedFieldName: "pubkey".}: HashedValidatorPubKey
    withdrawal_credentials*: Eth2Digest
    effective_balance*: Gwei
    slashed*: bool
    activation_eligibility_epoch*: Epoch
    activation_epoch*: Epoch
    exit_epoch*: Epoch
    withdrawable_epoch*: Epoch
    pq_pubkey*: XMSSPubkey
    vrf_root*: VRFRoot
    pq_activation_epoch*: Epoch

  # Hybrid BLS + PQ Builder
  PqDasBuilder* {.sszActiveFields: [1, 1, 1, 1, 1, 1, 1, 1].} = object
    pubkey*: ValidatorPubKey
    version*: uint8
    execution_address*: ExecutionAddress
    balance*: Gwei
    deposit_epoch*: Epoch
    withdrawable_epoch*: Epoch
    pq_pubkey*: XMSSPubkey
    pq_activation_epoch*: Epoch

  Attestation* {.sszActiveFields: [1, 1, 1, 1].} = object
    aggregation_bits*: gloas.AggregationBits
    data*: AttestationData
    signature*: ConsensusSignatures
    committee_bits*: CommitteeBits

  TrustedAttestation* = Attestation

  IndexedAttestation* {.sszActiveFields: [1, 1, 1].} = object
    attesting_indices*: gloas.AttestingIndices
    data*: AttestationData
    signature*: ConsensusSignatures

  TrustedIndexedAttestation* = IndexedAttestation

  AttesterSlashing* = object
    attestation_1*: IndexedAttestation
    attestation_2*: IndexedAttestation

  TrustedAttesterSlashing* = AttesterSlashing

  PqDasSignedBeaconBlockHeader* = object
    message*: BeaconBlockHeader
    signature*: ConsensusSignature

  PqDasProposerSlashing* = object
    signed_header_1*: PqDasSignedBeaconBlockHeader
    signed_header_2*: PqDasSignedBeaconBlockHeader

  PqDasTrustedProposerSlashing* = PqDasProposerSlashing

  PqDasSignedVoluntaryExit* = object
    message*: VoluntaryExit
    signature*: ConsensusSignature

  PqDasTrustedSignedVoluntaryExit* = PqDasSignedVoluntaryExit

  PqDasSingleAttestation* = object
    committee_index*: uint64
    attester_index*: uint64
    data*: AttestationData
    signature*: ConsensusSignature

  PqDasPayloadAttestationMessage* = object
    validator_index*: uint64
    data*: gloas.PayloadAttestationData
    signature*: ConsensusSignature

  SignedExecutionPayloadBid* = object
    message*: gloas.ExecutionPayloadBid
    signature*: ConsensusSignature

  PqDasSignedProposerPreferences* = object
    message*: gloas.ProposerPreferences
    signature*: ConsensusSignature

  PqDasExecutionPayloadEnvelope* {.sszActiveFields: [1, 1, 1, 1, 1].} = object
    payload*: gloas.ExecutionPayload
    execution_requests*: ExecutionRequests
    builder_index*: uint64
    beacon_block_root*: Eth2Digest
    parent_beacon_block_root*: Eth2Digest

  PqDasTrustedExecutionPayloadEnvelope* {.
      sszActiveFields: [1, 1, 1, 1, 1].} = object
    payload*: gloas.ExecutionPayload
    execution_requests*: ExecutionRequests
    builder_index*: uint64
    beacon_block_root*: Eth2Digest
    parent_beacon_block_root*: Eth2Digest

  PqDasSignedExecutionPayloadEnvelope* = object
    message*: PqDasExecutionPayloadEnvelope
    signature*: ConsensusSignature

  PqDasTrustedSignedExecutionPayloadEnvelope* = object
    message*: PqDasTrustedExecutionPayloadEnvelope
    signature*: ConsensusSignature

  PqDasSignedExecutionPayloadEnvelopeContents* = object
    signed_execution_payload_envelope*: PqDasSignedExecutionPayloadEnvelope
    kzg_proofs*: fulu.KzgProofs
    blobs*: deneb.Blobs

  # MetaDataV4 (128-bit attnets, no syncnets)
  MetaDataV4* = object
    seq_number*: uint64
    attnets*: BitArray[int(PQ_DAS_SUBNET_COUNT)]
    custody_group_count*: uint64

  # ProgressiveContainer width=57, gaps=(22, 23) (55 active fields)
  BeaconState* {.sszActiveFields: [
      1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
      1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
      1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1].} = object
    genesis_time*: uint64
    genesis_validators_root*: Eth2Digest
    slot*: Slot
    fork*: Fork
    latest_block_header*: BeaconBlockHeader
    block_roots*: HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]
    state_roots*: HashArray[Limit SLOTS_PER_HISTORICAL_ROOT, Eth2Digest]
    historical_roots*: HashList[Eth2Digest, Limit HISTORICAL_ROOTS_LIMIT]
    eth1_data*: Eth1Data
    eth1_data_votes*:
      HashList[Eth1Data, Limit(EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH)]
    eth1_deposit_index*: uint64
    validators*: HashSeq[PqDasValidator]
    balances*: HashSeq[Gwei]
    randao_mixes*: HashArray[Limit EPOCHS_PER_HISTORICAL_VECTOR, Eth2Digest]
    slashings*: HashArray[Limit EPOCHS_PER_SLASHINGS_VECTOR, Gwei]
    previous_epoch_participation*: EpochParticipationFlags
    current_epoch_participation*: EpochParticipationFlags
    justification_bits*: JustificationBits
    previous_justified_checkpoint*: Checkpoint
    current_justified_checkpoint*: Checkpoint
    finalized_checkpoint*: Checkpoint
    inactivity_scores*: InactivityScores
    # [Removed in PQ-DAS] current_sync_committee (gap 22), next_sync_committee (gap 23)
    latest_block_hash*: Eth2Digest
    next_withdrawal_index*: WithdrawalIndex
    next_withdrawal_validator_index*: uint64
    historical_summaries*:
      HashList[HistoricalSummary, Limit HISTORICAL_ROOTS_LIMIT]
    deposit_requests_start_index*: uint64
    deposit_balance_to_consume*: Gwei
    exit_balance_to_consume*: Gwei
    earliest_exit_epoch*: Epoch
    consolidation_balance_to_consume*: Gwei
    earliest_consolidation_epoch*: Epoch
    pending_deposits*: HashSeq[PendingDeposit]
    pending_partial_withdrawals*: HashSeq[PendingPartialWithdrawal]
    pending_consolidations*: HashSeq[PendingConsolidation]
    proposer_lookahead*:
      HashArray[Limit ((MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH), uint64]
    builders*: HashSeq[PqDasBuilder]
    next_withdrawal_builder_index*: uint64
    execution_payload_availability*: BitArray[int(SLOTS_PER_HISTORICAL_ROOT)]
    builder_pending_payments*:
      HashArray[Limit 2 * SLOTS_PER_EPOCH, BuilderPendingPayment]
    builder_pending_withdrawals*: HashSeq[BuilderPendingWithdrawal]
    latest_execution_payload_bid*: gloas.ExecutionPayloadBid
    payload_expected_withdrawals*: HashSeq[Withdrawal]
    ptc_window*:
      HashArray[Limit ((2 + MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH),
        HashArray[Limit PTC_SIZE_PQ_DAS, uint64]]
    audited_slots*: AuditedSlots
    previous_round_target_votes*: RoundTargetVotes
    current_round_target_votes*: RoundTargetVotes
    current_ffg_round*: uint64
    previous_round_start_epoch*: Epoch
    current_round_start_epoch*: Epoch
    previous_round_target_root*: Eth2Digest
    current_round_target_root*: Eth2Digest
    previous_justified_round*: uint64
    current_justified_round*: uint64
    finalized_round*: uint64

  BeaconStateRef* = ref BeaconState not nil
  NilableBeaconStateRef* = ref BeaconState

  HashedBeaconState* = object
    data*: BeaconState
    root*: Eth2Digest

  BeaconBlock* = object
    slot*: Slot
    proposer_index*: uint64
    parent_root*: Eth2Digest
    state_root*: Eth2Digest
    body*: BeaconBlockBody

  SigVerifiedBeaconBlock* = object
    slot*: Slot
    proposer_index*: uint64
    parent_root*: Eth2Digest
    state_root*: Eth2Digest
    body*: SigVerifiedBeaconBlockBody

  TrustedBeaconBlock* = object
    slot*: Slot
    proposer_index*: uint64
    parent_root*: Eth2Digest
    state_root*: Eth2Digest
    body*: TrustedBeaconBlockBody

  # ProgressiveContainer width=13, gaps=(8, 11) (11 active fields)
  BeaconBlockBody* {.sszActiveFields: [
      1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1].} = object
    randao_reveal*: RandaoReveal
    eth1_data*: Eth1Data
    graffiti*: GraffitiBytes
    proposer_slashings*: seq[PqDasProposerSlashing]
    attester_slashings*: seq[AttesterSlashing]
    attestations*: seq[Attestation]
    deposits*: seq[Deposit]
    voluntary_exits*: seq[PqDasSignedVoluntaryExit]
    # [Removed in PQ-DAS] sync_aggregate (gap 8)
    bls_to_execution_changes*: SignedBLSToExecutionChangeList
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    # [Removed in PQ-DAS] payload_attestations (gap 11)
    parent_execution_requests*: ExecutionRequests

  SigVerifiedBeaconBlockBody* {.sszActiveFields: [
      1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1].} = object
    randao_reveal*: RandaoReveal
    eth1_data*: Eth1Data
    graffiti*: GraffitiBytes
    proposer_slashings*: seq[PqDasTrustedProposerSlashing]
    attester_slashings*: seq[TrustedAttesterSlashing]
    attestations*: seq[TrustedAttestation]
    deposits*: seq[Deposit]
    voluntary_exits*: seq[PqDasTrustedSignedVoluntaryExit]
    bls_to_execution_changes*: SignedBLSToExecutionChangeList
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    parent_execution_requests*: ExecutionRequests

  TrustedBeaconBlockBody* {.sszActiveFields: [
      1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1].} = object
    randao_reveal*: RandaoReveal
    eth1_data*: Eth1Data
    graffiti*: GraffitiBytes
    proposer_slashings*: seq[PqDasTrustedProposerSlashing]
    attester_slashings*: seq[TrustedAttesterSlashing]
    attestations*: seq[TrustedAttestation]
    deposits*: seq[Deposit]
    voluntary_exits*: seq[PqDasTrustedSignedVoluntaryExit]
    bls_to_execution_changes*: SignedBLSToExecutionChangeList
    signed_execution_payload_bid*: SignedExecutionPayloadBid
    parent_execution_requests*: ExecutionRequests

  SignedBeaconBlock* = object
    message*: BeaconBlock
    signature*: ConsensusSignature
    root* {.dontSerialize.}: Eth2Digest

  SigVerifiedSignedBeaconBlock* = object
    message*: SigVerifiedBeaconBlock
    signature*: ConsensusSignature
    root* {.dontSerialize.}: Eth2Digest

  TrustedSignedBeaconBlock* = object
    message*: TrustedBeaconBlock
    signature*: ConsensusSignature
    root* {.dontSerialize.}: Eth2Digest

  SomeSignedBeaconBlock* =
    SignedBeaconBlock | SigVerifiedSignedBeaconBlock | TrustedSignedBeaconBlock
  SomeBeaconBlock* =
    BeaconBlock | SigVerifiedBeaconBlock | TrustedBeaconBlock
  SomeBeaconBlockBody* =
    BeaconBlockBody | SigVerifiedBeaconBlockBody | TrustedBeaconBlockBody

  BlockContents* = object
    `block`*: pq_das.BeaconBlock
    kzg_proofs*: fulu.KzgProofs
    blobs*: Blobs

  PqDasBeaconBlockValidatorChanges* = object
    proposer_slashings*: seq[PqDasProposerSlashing]
    attester_slashings*: seq[AttesterSlashing]
    voluntary_exits*: seq[PqDasSignedVoluntaryExit]
    bls_to_execution_changes*: SignedBLSToExecutionChangeList

  SomeIndexedAttestation* = IndexedAttestation
  SomeAttesterSlashing* = AttesterSlashing

static:
  doAssert fixedPortionSize(ValidatorPQRegistrationRequest) == 148
  doAssert fixedPortionSize(BuilderPQRegistrationRequest) == 108

# ----------------------------------------------------------------------------
# Pubkey accessors for PqDasValidator

template pubkey*(v: PqDasValidator): ValidatorPubKey =
  v.pubkeyData.pubkey

# ----------------------------------------------------------------------------
# Conversions for ConsensusSignature and RandaoReveal

func toConsensusSignature*(sig: ValidatorSig): ConsensusSignature =
  var bytes = newSeq[byte](RawSigSize)
  bytes[0 ..< RawSigSize] = sig.blob
  ConsensusSignature.init(bytes)

func toConsensusSignature*(sig: XMSSSignature): ConsensusSignature =
  var bytes = newSeq[byte](XMSS_SIGNATURE_SIZE)
  bytes[0 ..< XMSS_SIGNATURE_SIZE] = sig.blob
  ConsensusSignature.init(bytes)

func toConsensusSignature*(sig: CookedSig): ConsensusSignature =
  toConsensusSignature(sig.toValidatorSig())

func toValidatorSig*(sig: ConsensusSignature): Opt[ValidatorSig] =
  if sig.len != RawSigSize:
    return Opt.none(ValidatorSig)
  var res: ValidatorSig
  res.blob[0 ..< RawSigSize] = sig.asSeq
  Opt.some(res)

func toXmssSignature*(sig: ConsensusSignature): Opt[XMSSSignature] =
  if sig.len != XMSS_SIGNATURE_SIZE:
    return Opt.none(XMSSSignature)
  var res: XMSSSignature
  res.blob[0 ..< XMSS_SIGNATURE_SIZE] = sig.asSeq
  Opt.some(res)

func isEmpty*(sig: ConsensusSignature): bool =
  sig.len == 0

func toRandaoReveal*(sig: ValidatorSig): RandaoReveal =
  var bytes = newSeq[byte](RawSigSize)
  bytes[0 ..< RawSigSize] = sig.blob
  RandaoReveal.init(bytes)

func toRandaoReveal*(sig: CookedSig): RandaoReveal =
  toRandaoReveal(sig.toValidatorSig())

func toRandaoReveal*(proof: VRFProofArray): RandaoReveal =
  var bytes = newSeq[byte](VRF_PROOF_SIZE)
  for i in 0 ..< VRF_TREE_DEPTH + 1:
    bytes[i * VRF_VALUE_SIZE ..< (i + 1) * VRF_VALUE_SIZE] = proof[i].blob
  RandaoReveal.init(bytes)

func toValidatorSig*(reveal: RandaoReveal): Opt[ValidatorSig] =
  if reveal.len != RawSigSize:
    return Opt.none(ValidatorSig)
  var res: ValidatorSig
  res.blob[0 ..< RawSigSize] = reveal.asSeq
  Opt.some(res)

func toVrfProof*(reveal: RandaoReveal): Opt[VRFProofArray] =
  if reveal.len != VRF_PROOF_SIZE:
    return Opt.none(VRFProofArray)
  var res: VRFProofArray
  for i in 0 ..< VRF_TREE_DEPTH + 1:
    res[i].blob[0 ..< VRF_VALUE_SIZE] =
      reveal.asSeq.toOpenArray(i * VRF_VALUE_SIZE, (i + 1) * VRF_VALUE_SIZE - 1)
  Opt.some(res)

func toHex*(sig: ConsensusSignature | RandaoReveal): string =
  "0x" & byteutils.toHex(sig.asSeq)

func shortLog*(sig: ConsensusSignature | RandaoReveal): string =
  if sig.len == 0:
    "0x"
  elif sig.len >= 4:
    byteutils.toHex(sig.asSeq.toOpenArray(0, 3)) & "(" & $sig.len & "B)"
  else:
    byteutils.toHex(sig.asSeq) & "(" & $sig.len & "B)"

func isZero*(x: AuditedSlot): bool =
  x == default(AuditedSlot)

# ----------------------------------------------------------------------------
# Predicate helpers

func is_pq_validator*(validator: PqDasValidator, epoch: Epoch): bool =
  validator.pq_activation_epoch <= epoch

func is_pq_builder*(builder: PqDasBuilder, epoch: Epoch): bool =
  builder.pq_activation_epoch <= epoch

func compute_pq_das_randao_mix*(
    prev_randao: Eth2Digest, proof: VRFProofArray): Eth2Digest =
  var buf {.noinit.}: array[32 + VRF_VALUE_SIZE + 4, byte]
  buf[0 ..< 32] = prev_randao.data
  buf[32 ..< 32 + VRF_VALUE_SIZE] = proof[0].blob
  buf[32 + VRF_VALUE_SIZE ..< buf.len] = distinctBase(DOMAIN_RANDAO)
  eth2digest(buf)

func emptyAuditedSlots*(): AuditedSlots =
  var res: AuditedSlots
  for i in 0 ..< res.data.len:
    res.data[i] = AuditedSlot(
      slot: Slot(0),
      committee_index: 0,
      committee_count: 1,
      audited: false)
  res

# ----------------------------------------------------------------------------
# ShortLog & Cast helpers

func shortLog*(v: SomeBeaconBlock): auto =
  (
    slot: shortLog(v.slot),
    proposer_index: v.proposer_index,
    parent_root: shortLog(v.parent_root),
    state_root: shortLog(v.state_root),
    eth1data: v.body.eth1_data,
    graffiti: $v.body.graffiti,
    proposer_slashings_len: v.body.proposer_slashings.len(),
    attester_slashings_len: v.body.attester_slashings.len(),
    attestations_len: v.body.attestations.len(),
    deposits_len: v.body.deposits.len(),
    voluntary_exits_len: v.body.voluntary_exits.len(),
    sync_committee_participants: -1,
    block_number: 0'u64,
    block_hash: "",
    parent_hash: "",
    fee_recipient: "",
    bls_to_execution_changes_len: v.body.bls_to_execution_changes.len(),
    blob_kzg_commitments_len:
      v.body.signed_execution_payload_bid.message.blob_kzg_commitments.len(),
  )

func shortLog*(v: SomeSignedBeaconBlock): auto =
  (
    blck: shortLog(v.message),
    signature: shortLog(v.signature)
  )

func shortLog*(v: PqDasExecutionPayloadEnvelope): auto =
  (
    beacon_block_root: shortLog(v.beacon_block_root),
    parent_beacon_block_root: shortLog(v.parent_beacon_block_root),
    builder_index: v.builder_index,
    block_hash: shortLog(v.payload.block_hash),
    slot: v.payload.slot_number,
  )

func shortLog*(v: PqDasPayloadAttestationMessage): auto =
  (
    validator_index: v.validator_index,
    data: (
      beacon_block_root: shortLog(v.data.beacon_block_root),
      slot: v.data.slot,
      payload_present: v.data.payload_present,
      blob_data_available: v.data.blob_data_available),
    signature: shortLog(v.signature)
  )

func shortLog*(v: PqDasSignedProposerPreferences): auto =
  (
    proposal_slot: v.message.proposal_slot,
    validator_index: v.message.validator_index,
    fee_recipient: v.message.fee_recipient,
    target_gas_limit: v.message.target_gas_limit,
    signature: shortLog(v.signature)
  )

func shortLog*(v: Attestation): auto =
  (
    aggregation_bits: $v.aggregation_bits.countOnes() & "/" &
      $v.aggregation_bits.len(),
    committee_bits: v.committee_bits,
    data: shortLog(v.data),
    signatures: v.signature.len
  )

func shortLog*(v: PqDasSingleAttestation): auto =
  (
    committee_index: v.committee_index,
    attester_index: v.attester_index,
    data: shortLog(v.data),
    signature: shortLog(v.signature)
  )

func shortLog*(v: IndexedAttestation): auto =
  (
    attesting_indices: v.attesting_indices,
    data: shortLog(v.data),
    signatures: v.signature.len
  )

func shortLog*(v: AttesterSlashing): auto =
  (
    attestation_1: shortLog(v.attestation_1),
    attestation_2: shortLog(v.attestation_2),
  )

func shortLog*(v: PqDasSignedBeaconBlockHeader): auto =
  (
    message: shortLog(v.message),
    signature: shortLog(v.signature)
  )

func shortLog*(v: PqDasProposerSlashing): auto =
  (
    signed_header_1: shortLog(v.signed_header_1),
    signed_header_2: shortLog(v.signed_header_2)
  )

func shortLog*(v: PqDasSignedVoluntaryExit): auto =
  (
    message: shortLog(v.message),
    signature: shortLog(v.signature)
  )

chronicles.formatIt PqDasSingleAttestation: shortLog(it)
chronicles.formatIt PqDasPayloadAttestationMessage: shortLog(it)
chronicles.formatIt PqDasSignedVoluntaryExit: shortLog(it)

template asSigned*(
    x: SigVerifiedSignedBeaconBlock |
       TrustedSignedBeaconBlock): SignedBeaconBlock =
  isomorphicCast[SignedBeaconBlock](x)

template asSigned*(
    x: PqDasTrustedSignedExecutionPayloadEnvelope
): PqDasSignedExecutionPayloadEnvelope =
  isomorphicCast[PqDasSignedExecutionPayloadEnvelope](x)

template asSigVerified*(
    x: SignedBeaconBlock |
       TrustedSignedBeaconBlock): SigVerifiedSignedBeaconBlock =
  isomorphicCast[SigVerifiedSignedBeaconBlock](x)

template asSigVerified*(
    x: BeaconBlock | TrustedBeaconBlock): SigVerifiedBeaconBlock =
  isomorphicCast[SigVerifiedBeaconBlock](x)

template asTrusted*(
    x: SignedBeaconBlock |
       SigVerifiedSignedBeaconBlock): TrustedSignedBeaconBlock =
  isomorphicCast[TrustedSignedBeaconBlock](x)

iterator getValidatorIndices*(attester_slashing: AttesterSlashing): uint64 =
  for validator_index in commonIndices(
      attester_slashing.attestation_1.attesting_indices.asSeq,
      attester_slashing.attestation_2.attesting_indices.asSeq):
    yield validator_index

template slot*(v: PqDasExecutionPayloadEnvelope): Slot = v.payload.slot_number
template slot*(v: PqDasSignedExecutionPayloadEnvelope): Slot = v.message.slot

template builder_index*(v: BeaconBlock | TrustedBeaconBlock): uint64 =
  if v.body.signed_execution_payload_bid.message.builder_index ==
      BUILDER_INDEX_SELF_BUILD:
    v.proposer_index
  else:
    v.body.signed_execution_payload_bid.message.builder_index
template builder_index*(
    v: SignedBeaconBlock | TrustedSignedBeaconBlock): uint64 =
  v.message.builder_index
