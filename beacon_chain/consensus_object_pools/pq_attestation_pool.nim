# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Attestation pool for Izar.
##
## Attestations are not aggregated on the network: the pool keeps the
## `SingleAttestation`s received, with their XMSS signature, and a proposer
## makes the attestations of its block from them, one per data, with a
## signature for each attester.
##
## https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#attestations

import
  std/[algorithm, sets, tables],
  chronicles,
  ../spec/[beaconstate, forks, helpers, signatures, validator],
  ./[blockchain_dag, spec_cache]

logScope: topics = "pq_attpool"

const PoolLookbackSlots = 2 * SLOTS_PER_EPOCH

type
  PqPackingStats* = object
    ## What `getAttestationsForBlock` did, for the measurement events
    eligibleCore*, eligibleOrbit*: int
      ## Single attestations that could have gone in the block
    selectedCore*, selectedOrbit*: int
      ## Signatures that went in
    slashingSignatures*: int
    signatureBudget*: int

  PqAttestationGroup = object
    data: AttestationData
    singles: Table[uint64, PqSingleAttestation]
      ## Attester index -> the first single attestation of the attester with
      ## this data

  PqAttestationPool* = object
    dag: ChainDAGRef
    groups: Table[Eth2Digest, PqAttestationGroup]
      ## By `hash_tree_root(data)`

func init*(T: type PqAttestationPool, dag: ChainDAGRef): T =
  T(dag: dag)

proc addSingleAttestation*(
    pool: var PqAttestationPool, attestation: PqSingleAttestation) =
  ## Record a (verified) single attestation. The first one of each attester
  ## for each data is kept: XMSS signatures are not unique, and any one does.
  let data_root = hash_tree_root(attestation.data)
  discard pool.groups.mgetOrPut(data_root, PqAttestationGroup(
    data: attestation.data)).singles.hasKeyOrPut(
      attestation.attester_index, attestation)

func singleAttestationCount*(pool: PqAttestationPool): int =
  var res = 0
  for group in pool.groups.values:
    res += group.singles.len
  res

proc prune*(pool: var PqAttestationPool, wallSlot: Slot) =
  var toDel: seq[Eth2Digest]
  for data_root, group in pool.groups:
    if group.data.slot + PoolLookbackSlots < wallSlot:
      toDel.add data_root
  for data_root in toDel:
    pool.groups.del data_root

# https://github.com/ethereum/consensus-specs/blob/v1.7.3/specs/izar/validator.md#attestations
proc getAttestationsForBlock*(
    pool: PqAttestationPool, state: izar.BeaconState, cache: var StateCache,
    attester_slashings: openArray[izar.AttesterSlashing],
    stats: var PqPackingStats): seq[izar.Attestation] =
  ## `compute_block_attestations`: the attestations of a block on ``state``,
  ## made from the single attestations of the pool, within the signatures that
  ## the block's ``attester_slashings`` leave.
  ##
  ## The single attestations are taken in order of the reward they bring
  ## (validator.md):
  ##
  ## 1. only those that earn their attester a flag it does not have yet for
  ##    the data's target epoch;
  ## 2. those of the previous slot first, then those still timely for the
  ##    source flag, then the rest, those with a target in the previous epoch
  ##    first;
  ## 3. within a slot, data with more attesters first.
  ##
  ## Among those of a class, the oldest slot comes first: it is the closest to
  ## losing its flags. The signatures were verified when the single
  ## attestations were received, against the same public keys: those of
  ## ``state`` are those of the validators then, as public keys do not change.
  type Candidate = object
    data: AttestationData
    data_root: Eth2Digest
    priority: int
    attesters: seq[PqSingleAttestation]
      ## Sorted by attester index

  let
    current_epoch = get_current_epoch(state)
    parent_slot = state.latest_execution_payload_bid.slot

  var candidates: seq[Candidate]
  for data_root, group in pool.groups:
    let
      data = group.data
      target_epoch = check_attestation_data(state, data).valueOr:
        continue
      inclusion_delay = state.slot - data.slot
      flags = get_attestation_participation_flag_indices(
        state, data, inclusion_delay, parent_slot)
    if flags == {}:
      continue

    let committees_per_slot =
      get_committee_count_per_slot(state, target_epoch, cache)
    var candidate = Candidate(data: data, data_root: data_root)
    for attester_index, single in group.singles:
      if single.committee_index >= committees_per_slot:
        continue
      var in_committee = false
      for _, validator_index in get_beacon_committee(
          state, data.slot, CommitteeIndex(single.committee_index), cache):
        if validator_index.uint64 == attester_index:
          in_committee = true
          break
      if not in_committee:
        continue
      let participation =
        if target_epoch == current_epoch:
          state.current_epoch_participation[attester_index]
        else:
          state.previous_epoch_participation[attester_index]
      var earns = false
      for flag in flags:
        if not participation.has_flag(flag):
          earns = true
          break
      if earns:
        candidate.attesters.add single
        if state.has_attesting_set(target_epoch) and
            state.get_attesting_set(target_epoch).orbit.binarySearch(
              attester_index) >= 0:
          inc stats.eligibleOrbit
        else:
          inc stats.eligibleCore
    if candidate.attesters.len == 0:
      continue

    candidate.attesters.sort(proc(a, b: PqSingleAttestation): int =
      cmp(a.attester_index, b.attester_index))
    candidate.priority =
      if data.slot + 1 == state.slot:
        0
      elif TIMELY_SOURCE_FLAG_INDEX in flags:
        1
      elif target_epoch < current_epoch:
        2
      else:
        3
    candidates.add candidate

  candidates.sort(proc(a, b: Candidate): int =
    result = cmp(a.priority, b.priority)
    if result != 0: return
    result = cmp(a.data.slot, b.data.slot)
    if result != 0: return
    result = cmp(b.attesters.len, a.attesters.len)
    if result != 0: return
    # The same attestations each time for the same pool
    for i in 0 ..< a.data_root.data.len:
      result = cmp(a.data_root.data[i], b.data_root.data[i])
      if result != 0: return)

  # `group_single_attestations`
  var slashing_signature_count = 0'u64
  for attester_slashing in attester_slashings:
    slashing_signature_count +=
      attester_slashing.attestation_1.attesting_indices.lenu64 +
      attester_slashing.attestation_2.attesting_indices.lenu64
  let signature_budget =
    if slashing_signature_count >= MAX_ATTESTATION_SIGNATURES_PER_BLOCK:
      0'u64
    else:
      MAX_ATTESTATION_SIGNATURES_PER_BLOCK - slashing_signature_count
  stats.slashingSignatures = slashing_signature_count.int
  stats.signatureBudget = signature_budget.int

  var
    res: seq[izar.Attestation]
    signature_count = 0'u64
    orbit_signature_count = 0'u64
  for candidate in candidates:
    if signature_count == signature_budget or
        res.lenu64 == MAX_ATTESTATIONS_IZAR:
      break
    # The attesters of the lowest indices, as the spec takes them in the
    # order received and this pool has no order of arrival, with at most
    # `MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK` of the orbit
    let epoch = candidate.data.slot.epoch
    var group: seq[PqSingleAttestation]
    for single in candidate.attesters:
      if signature_count == signature_budget:
        break
      let is_orbit =
        state.has_attesting_set(epoch) and
        state.get_attesting_set(epoch).orbit.binarySearch(
          single.attester_index) >= 0
      if is_orbit:
        if orbit_signature_count == MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK:
          continue
        inc orbit_signature_count
        inc stats.selectedOrbit
      else:
        inc stats.selectedCore
      group.add single
      inc signature_count
    if group.len == 0:
      continue

    # `compute_attestation_from_group`
    var
      committee_indices: seq[uint64]
      attester_indices: HashSet[uint64]
    for single in group:
      attester_indices.incl single.attester_index
      if single.committee_index notin committee_indices:
        committee_indices.add single.committee_index
    committee_indices.sort()

    var
      attestation = izar.Attestation(data: candidate.data)
      bits: seq[bool]
    for committee_index in committee_indices:
      attestation.committee_bits[committee_index.int] = true
      for _, validator_index in get_beacon_committee(
          state, candidate.data.slot, CommitteeIndex(committee_index), cache):
        bits.add validator_index.uint64 in attester_indices
    attestation.aggregation_bits = gloas.AggregationBits.init(bits.len)
    for i, bit in bits:
      if bit:
        attestation.aggregation_bits.setBit(i)
    for single in group:
      attestation.signature.add single.signature
    res.add attestation

  debug "Attestations for block",
    slot = state.slot, attestations = res.len, signatures = signature_count,
    candidates = candidates.len
  res

proc getAttestationsForBlock*(
    pool: PqAttestationPool, state: izar.BeaconState, cache: var StateCache,
    attester_slashings: openArray[izar.AttesterSlashing]): seq[izar.Attestation] =
  var stats: PqPackingStats
  pool.getAttestationsForBlock(state, cache, attester_slashings, stats)

# ----------------------------------------------------------------------------
# PQ-DAS attestation pool & block packing (`validator.md`)

type
  PqDasAttestationGroup = object
    data: AttestationData
    singles: Table[uint64, PqDasSingleAttestation]

  PqDasAttestationPool* = object
    groups*: Table[Eth2Digest, PqDasAttestationGroup]
    seenEpochs*: HashSet[(Epoch, uint64)]

func init*(T: type PqDasAttestationPool): T =
  T()

func hasSeen*(
    pool: PqDasAttestationPool, att_epoch: Epoch, attester_index: uint64): bool =
  (att_epoch, attester_index) in pool.seenEpochs

proc addSingleAttestation*(
    pool: var PqDasAttestationPool,
    attestation: PqDasSingleAttestation): bool =
  ## Record a verified PQ-DAS `SingleAttestation`, deduplicated by
  ## `(data.slot.epoch, attester_index)` so multi-epoch FFG rounds accept one
  ## vote per validator per epoch.
  let key = (attestation.data.slot.epoch, attestation.attester_index)
  if pool.seenEpochs.containsOrIncl(key):
    return false
  let data_root = hash_tree_root(attestation.data)
  discard pool.groups.mgetOrPut(
    data_root, PqDasAttestationGroup(data: attestation.data)
  ).singles.hasKeyOrPut(attestation.attester_index, attestation)
  true

func singleAttestationCount*(pool: PqDasAttestationPool): int =
  for group in pool.groups.values:
    result += group.singles.len

func getSingleAttestations*(
    pool: PqDasAttestationPool,
    slot: Opt[Slot] = Opt.none(Slot),
    committee_index: Opt[uint64] = Opt.none(uint64)):
    seq[PqDasSingleAttestation] =
  for group in pool.groups.values:
    if slot.isSome and group.data.slot != slot.get:
      continue
    for single in group.singles.values:
      if committee_index.isSome and
          single.committee_index != committee_index.get:
        continue
      result.add single

proc prune*(pool: var PqDasAttestationPool, wallSlot: Slot) =
  var toDel: seq[Eth2Digest]
  for data_root, group in pool.groups:
    if group.data.slot + PoolLookbackSlots < wallSlot:
      toDel.add data_root
  for data_root in toDel:
    pool.groups.del data_root

  let wallEpoch = wallSlot.epoch
  if wallEpoch >= 2.Epoch:
    let cutoff = wallEpoch - 2
    var stale: seq[(Epoch, uint64)]
    for key in pool.seenEpochs:
      if key[0] < cutoff:
        stale.add key
    for key in stale:
      pool.seenEpochs.excl key

proc is_valid_single_attestation_for_block*(
    cfg: RuntimeConfig,
    state: pq_das.BeaconState,
    single_attestation: PqDasSingleAttestation,
    parent_slot: Slot,
    audit_seed: Eth2Digest,
    cache: var StateCache,
    checkSignature = true): bool =
  ## Check whether `single_attestation` belongs to a secret-audited committee
  ## of this block and passes full consensus verification.
  let
    data = single_attestation.data
    att_epoch = data.slot.epoch
  if data.slot notin get_block_audited_slot_range(cfg, state, parent_slot):
    return false

  let
    committee_count = get_committee_count_per_slot(state, att_epoch, cache)
    expected_committee = compute_audited_committee_index(
      audit_seed, data.slot, committee_count)
  if single_attestation.committee_index != expected_committee:
    return false
  if data.index >= 2'u64:
    return false
  if is_attestation_same_slot(state, data) and data.index != 0'u64:
    return false

  if att_epoch >= state.current_round_start_epoch:
    if data.target.epoch != state.current_round_start_epoch:
      return false
    if data.source != state.current_justified_checkpoint:
      return false
  else:
    if state.current_ffg_round <= 1'u64:
      return false
    if data.target.epoch != state.previous_round_start_epoch:
      return false
    if data.source != state.previous_justified_checkpoint:
      return false

  var in_committee = false
  for _, validator_index in get_beacon_committee(
      state, data.slot, expected_committee, cache):
    if validator_index.uint64 == single_attestation.attester_index:
      in_committee = true
      break
  if not in_committee:
    return false

  if not checkSignature:
    return true

  verify_validator_signature(
    state,
    single_attestation.attester_index,
    att_epoch,
    data,
    DOMAIN_BEACON_ATTESTER,
    single_attestation.signature)

func compute_attestation_from_group*(
    state: pq_das.BeaconState,
    group: openArray[PqDasSingleAttestation],
    cache: var StateCache): pq_das.Attestation =
  ## Pack a same-data, same-committee group of verified `SingleAttestation`s
  ## into an unaggregated `pq_das.Attestation` sorted by validator index.
  doAssert group.len > 0
  let
    data = group[0].data
    committee_index = group[0].committee_index
  var sortedGroup = @group
  sortedGroup.sort(proc(a, b: PqDasSingleAttestation): int =
    cmp(a.attester_index, b.attester_index))

  var attester_indices: HashSet[uint64]
  for single in sortedGroup:
    attester_indices.incl single.attester_index

  let committee = get_beacon_committee(state, data.slot, committee_index, cache)
  var agg_bits = gloas.AggregationBits.init(committee.len)
  for i, validator_index in committee:
    if validator_index.uint64 in attester_indices:
      agg_bits.setBit(i)

  var signatures: ConsensusSignatures
  for single in sortedGroup:
    signatures.add single.signature

  var committee_bits: pq_das.CommitteeBits
  committee_bits[int(committee_index)] = true

  pq_das.Attestation(
    aggregation_bits: agg_bits,
    data: data,
    signature: signatures,
    committee_bits: committee_bits)

proc compute_block_attestations*(
    cfg: RuntimeConfig,
    state: pq_das.BeaconState,
    parent_slot: Slot,
    audit_seed: Eth2Digest,
    single_attestations: openArray[PqDasSingleAttestation],
    attester_slashings: openArray[pq_das.AttesterSlashing],
    cache: var StateCache,
    checkSignature = true): seq[pq_das.Attestation] =
  ## Pack valid secret-audited `SingleAttestation`s for a PQ-DAS block, ranking
  ## by descending `effective_balance` (with PQ status as tie-break) within
  ## `MAX_ATTESTATION_SIGNATURES_PER_BLOCK_PQ_DAS` and `MAX_ATTESTATIONS_PQ_DAS`.
  var slashing_sigs = 0'u64
  for s in attester_slashings:
    slashing_sigs +=
      s.attestation_1.attesting_indices.lenu64 +
      s.attestation_2.attesting_indices.lenu64
  let signature_budget =
    if slashing_sigs >= MAX_ATTESTATION_SIGNATURES_PER_BLOCK_PQ_DAS:
      0'u64
    else:
      MAX_ATTESTATION_SIGNATURES_PER_BLOCK_PQ_DAS - slashing_sigs

  var prioritized = @single_attestations
  prioritized.sort(proc(a, b: PqDasSingleAttestation): int =
    let
      aInRange = a.attester_index < state.validators.lenu64
      bInRange = b.attester_index < state.validators.lenu64
      aBal =
        if aInRange: distinctBase(state.validators.item(a.attester_index).effective_balance)
        else: 0'u64
      bBal =
        if bInRange: distinctBase(state.validators.item(b.attester_index).effective_balance)
        else: 0'u64
    result = cmp(bBal, aBal)
    if result != 0: return
    let
      aPq =
        if aInRange and is_pq_validator(
            state.validators.item(a.attester_index), a.data.slot.epoch): 0
        else: 1
      bPq =
        if bInRange and is_pq_validator(
            state.validators.item(b.attester_index), b.data.slot.epoch): 0
        else: 1
    result = cmp(aPq, bPq)
    if result != 0: return
    result = cmp(a.attester_index, b.attester_index))

  var
    data_roots: seq[Eth2Digest]
    groups: seq[seq[PqDasSingleAttestation]]
    signature_count = 0'u64

  for single in prioritized:
    if signature_count >= signature_budget:
      break
    if not is_valid_single_attestation_for_block(
        cfg, state, single, parent_slot, audit_seed, cache, checkSignature):
      continue
    let data_root = hash_tree_root(single.data)
    var gIdx = data_roots.find(data_root)
    if gIdx < 0:
      if groups.lenu64 >= MAX_ATTESTATIONS_PQ_DAS:
        continue
      data_roots.add data_root
      groups.add @[]
      gIdx = groups.high
    var dup = false
    for existing in groups[gIdx]:
      if existing.attester_index == single.attester_index:
        dup = true
        break
    if not dup:
      groups[gIdx].add single
      inc signature_count

  for group in groups:
    if group.len > 0:
      result.add compute_attestation_from_group(state, group, cache)

proc getAttestationsForBlock*(
    pool: PqDasAttestationPool,
    cfg: RuntimeConfig,
    state: pq_das.BeaconState,
    parent_slot: Slot,
    audit_seed: Eth2Digest,
    attester_slashings: openArray[pq_das.AttesterSlashing],
    cache: var StateCache,
    checkSignature = true): seq[pq_das.Attestation] =
  let singles = pool.getSingleAttestations()
  compute_block_attestations(
    cfg, state, parent_slot, audit_seed, singles, attester_slashings, cache,
    checkSignature)
