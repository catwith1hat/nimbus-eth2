# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## PQ-DAS Supernode Fast Confirmation Rule (FCR)
## Implements `vendor/consensus-specs/specs/_features/pq_das/fast-confirmation.md`
## alongside canonical lean-node fork choice without mutating `store.latest_messages`.

import
  std/[algorithm, sets, tables],
  ../spec/[
    beaconstate, forks, helpers, signatures, state_transition,
    state_transition_block, validator],
  ./fork_choice_epbs

type
  PqDasLatestMessage* = object
    slot*: Slot
    root*: Eth2Digest
    payload_present*: bool

  PqDasForkChoiceNode* = object
    root*: Eth2Digest
    payload_status*: PayloadStatus

  PqDasForkChoiceStore* = object
    cfg*: RuntimeConfig
    current_slot*: Slot
    genesis_time_ms*: uint64
    justified_checkpoint*: Checkpoint
    finalized_checkpoint*: Checkpoint
    unrealized_justified_checkpoint*: Checkpoint
    unrealized_finalized_checkpoint*: Checkpoint
    proposer_boost_root*: Eth2Digest
    equivocating_indices*: HashSet[ValidatorIndex]
    blocks*: Table[Eth2Digest, pq_das.BeaconBlock]
    block_states*: Table[Eth2Digest, ref pq_das.BeaconState]
    payload_verified*: HashSet[Eth2Digest]
    latest_messages*: Table[ValidatorIndex, PqDasLatestMessage]
    head_root*: Eth2Digest

  PqDasEvidenceEntry* = object
    data*: AttestationData
    signature*: ConsensusSignature

  SupernodeFastConfirmationStore* = object
    store*: PqDasForkChoiceStore
    confirmed_root*: Eth2Digest
    gossip_latest_messages*: Table[ValidatorIndex, PqDasLatestMessage]
    gossip_equivocating_indices*: HashSet[ValidatorIndex]
    epoch_evidence*: Table[(Epoch, ValidatorIndex), PqDasEvidenceEntry]
    round_evidence*: Table[ValidatorIndex, Table[Epoch, PqDasEvidenceEntry]]
    supernode_target_votes*: Table[Checkpoint, HashSet[ValidatorIndex]]
    supernode_justified_checkpoint*: Checkpoint
    previous_epoch_observed_justified_checkpoint*: Checkpoint
    current_epoch_observed_justified_checkpoint*: Checkpoint
    previous_epoch_greatest_justified_checkpoint*: Checkpoint
    previous_slot_head*: Eth2Digest
    current_slot_head*: Eth2Digest
    confirmation_byzantine_threshold*: uint64

func satSub(a, b: uint64): uint64 =
  if a > b: a - b else: 0'u64

func get_current_store_epoch*(store: PqDasForkChoiceStore): Epoch =
  store.current_slot.epoch()

func get_block_slot*(store: PqDasForkChoiceStore, root: Eth2Digest): Slot =
  store.blocks.withValue(root, blck):
    return blck.slot
  GENESIS_SLOT

func get_block_epoch*(store: PqDasForkChoiceStore, root: Eth2Digest): Epoch =
  get_block_slot(store, root).epoch()

func is_payload_verified*(store: PqDasForkChoiceStore, root: Eth2Digest): bool =
  root in store.payload_verified

func get_ancestor_root*(
    store: PqDasForkChoiceStore, root: Eth2Digest, slot: Slot): Eth2Digest =
  var cur = root
  while cur in store.blocks:
    let blck = store.blocks.getOrDefault(cur)
    if blck.slot <= slot:
      return cur
    if blck.parent_root.isZero or blck.parent_root notin store.blocks:
      return cur
    cur = blck.parent_root
  cur

func get_checkpoint_block*(
    store: PqDasForkChoiceStore, root: Eth2Digest, epoch: Epoch): Eth2Digest =
  get_ancestor_root(store, root, epoch.start_slot())

func get_checkpoint_for_block*(
    store: PqDasForkChoiceStore, root: Eth2Digest, epoch: Epoch): Checkpoint =
  Checkpoint(epoch: epoch, root: get_checkpoint_block(store, root, epoch))

func is_ancestor*(
    store: PqDasForkChoiceStore, descendant: Eth2Digest,
    ancestor: Eth2Digest): bool =
  if descendant == ancestor:
    return true
  var cur = descendant
  while cur in store.blocks:
    let parent = store.blocks.getOrDefault(cur).parent_root
    if parent == ancestor:
      return true
    if parent.isZero or parent == cur or parent notin store.blocks:
      return false
    cur = parent
  false

func is_ancestor_node*(
    store: PqDasForkChoiceStore, descendant: PqDasForkChoiceNode,
    ancestor: PqDasForkChoiceNode): bool =
  if descendant.root == ancestor.root:
    if ancestor.payload_status == PAYLOAD_STATUS_FULL:
      return descendant.payload_status == PAYLOAD_STATUS_FULL
    return true
  is_ancestor(store, descendant.root, ancestor.root)

func get_ancestor_roots*(
    store: PqDasForkChoiceStore, headRoot, stopExclusive: Eth2Digest):
    seq[Eth2Digest] =
  var cur = headRoot
  while cur != stopExclusive and cur in store.blocks:
    result.add cur
    let parent = store.blocks.getOrDefault(cur).parent_root
    if parent.isZero or parent == cur:
      break
    cur = parent
  result.reverse()

func get_supported_node*(
    store: PqDasForkChoiceStore, msg: PqDasLatestMessage): PqDasForkChoiceNode =
  let status =
    if msg.payload_present and is_payload_verified(store, msg.root):
      PAYLOAD_STATUS_FULL
    elif msg.root in store.blocks and
        store.blocks.getOrDefault(msg.root).slot == msg.slot:
      PAYLOAD_STATUS_PENDING
    else:
      PAYLOAD_STATUS_EMPTY
  PqDasForkChoiceNode(root: msg.root, payload_status: status)

func get_node_for_root*(root: Eth2Digest): PqDasForkChoiceNode =
  PqDasForkChoiceNode(root: root, payload_status: PAYLOAD_STATUS_PENDING)

func get_pulled_up_head_state*(
    store: PqDasForkChoiceStore): ref pq_das.BeaconState =
  let head = store.head_root
  store.block_states.getOrDefault(head)

func get_supernode_fast_confirmation_store*(
    store: PqDasForkChoiceStore,
    confirmation_byzantine_threshold = 25'u64): SupernodeFastConfirmationStore =
  SupernodeFastConfirmationStore(
    store: store,
    confirmed_root: store.finalized_checkpoint.root,
    gossip_latest_messages: initTable[ValidatorIndex, PqDasLatestMessage](),
    gossip_equivocating_indices: store.equivocating_indices,
    epoch_evidence: initTable[(Epoch, ValidatorIndex), PqDasEvidenceEntry](),
    round_evidence: initTable[ValidatorIndex, Table[Epoch, PqDasEvidenceEntry]](),
    supernode_target_votes: initTable[Checkpoint, HashSet[ValidatorIndex]](),
    supernode_justified_checkpoint: store.justified_checkpoint,
    previous_epoch_observed_justified_checkpoint: store.finalized_checkpoint,
    current_epoch_observed_justified_checkpoint: store.finalized_checkpoint,
    previous_epoch_greatest_justified_checkpoint: store.justified_checkpoint,
    previous_slot_head: store.finalized_checkpoint.root,
    current_slot_head: store.finalized_checkpoint.root,
    confirmation_byzantine_threshold: confirmation_byzantine_threshold)

func build_single_attester_slashing*(
    attester_index: uint64,
    data_1: AttestationData,
    signature_1: ConsensusSignature,
    data_2: AttestationData,
    signature_2: ConsensusSignature): pq_das.AttesterSlashing =
  pq_das.AttesterSlashing(
    attestation_1: pq_das.IndexedAttestation(
      attesting_indices: @[attester_index],
      data: data_1,
      signature: @[signature_1]),
    attestation_2: pq_das.IndexedAttestation(
      attesting_indices: @[attester_index],
      data: data_2,
      signature: @[signature_2]))

proc prune_supernode_evidence*(
    fcr_store: var SupernodeFastConfirmationStore,
    retain_epochs = 2'u64, retain_rounds = 4'u64) =
  let
    current_epoch = get_current_store_epoch(fcr_store.store)
    min_epoch = Epoch(satSub(current_epoch.uint64, retain_epochs))
  var staleEpochKeys: seq[(Epoch, ValidatorIndex)]
  for key in fcr_store.epoch_evidence.keys:
    if key[0] < min_epoch:
      staleEpochKeys.add key
  for key in staleEpochKeys:
    fcr_store.epoch_evidence.del key

  var vKeys: seq[ValidatorIndex]
  for vidx in fcr_store.round_evidence.keys:
    vKeys.add vidx
  for vidx in vKeys:
    fcr_store.round_evidence.withValue(vidx, perVal):
      if perVal[].len > int(retain_rounds):
        var epochs: seq[Epoch]
        for ep in perVal[].keys:
          epochs.add ep
        epochs.sort()
        for i in 0 ..< epochs.len - int(retain_rounds):
          perVal[].del epochs[i]

func get_supernode_slot_committee*(
    store: PqDasForkChoiceStore, slot: Slot): HashSet[ValidatorIndex] =
  let shuffling_source = get_pulled_up_head_state(store)
  if shuffling_source.isNil or shuffling_source[].validators.len == 0:
    return
  var cache: StateCache
  let committees_count =
    get_committee_count_per_slot(shuffling_source[], slot.epoch(), cache)
  for c in 0'u64 ..< committees_count:
    for _, vidx in get_beacon_committee(shuffling_source[], slot, c, cache):
      result.incl vidx

func get_supernode_equivocating_indices*(
    fcr_store: SupernodeFastConfirmationStore): HashSet[ValidatorIndex] =
  fcr_store.store.equivocating_indices + fcr_store.gossip_equivocating_indices

func is_full_validator_set_covered*(start_slot, end_slot: Slot): bool =
  end_slot.uint64 >= start_slot.uint64 and
    (end_slot.uint64 - start_slot.uint64 + 1'u64) >= SLOTS_PER_EPOCH

func get_supernode_attestation_score*(
    fcr_store: SupernodeFastConfirmationStore,
    node: PqDasForkChoiceNode,
    balance_source: pq_das.BeaconState): Gwei =
  let
    store = fcr_store.store
    current_slot = store.current_slot
    equivocators = get_supernode_equivocating_indices(fcr_store)
    epoch = balance_source.slot.epoch()
  var total = 0.Gwei
  for vidx in balance_source.validators.vindices:
    let v = balance_source.validators.item(vidx)
    if is_active_validator(v, epoch) and not v.slashed and
        vidx notin equivocators:
      fcr_store.gossip_latest_messages.withValue(vidx, msg):
        if msg.slot < current_slot and
            is_ancestor_node(store, get_supported_node(store, msg), node):
          total += v.effective_balance
  total

func get_supernode_node_support_between_slots*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    nodes: HashSet[PqDasForkChoiceNode],
    start_slot, end_slot: Slot): Gwei =
  if start_slot > end_slot:
    return 0.Gwei
  let
    store = fcr_store.store
    current_slot = store.current_slot
    equivocators = get_supernode_equivocating_indices(fcr_store)
    balance_epoch = balance_source.slot.epoch()
  var participants: HashSet[ValidatorIndex]
  for s in start_slot.uint64 .. end_slot.uint64:
    participants.incl get_supernode_slot_committee(store, Slot(s))
  var total = 0.Gwei
  for vidx in participants:
    if vidx.uint64 < balance_source.validators.lenu64 and
        vidx notin equivocators:
      let v = balance_source.validators.item(vidx)
      if not v.slashed and is_active_validator(v, balance_epoch):
        fcr_store.gossip_latest_messages.withValue(vidx, msg):
          if msg.slot < current_slot and
              get_supported_node(store, msg) in nodes:
            total += v.effective_balance
  total

func compute_supernode_committee_weight_between_slots*(
    store: PqDasForkChoiceStore,
    balance_source: pq_das.BeaconState,
    start_slot, end_slot: Slot): Gwei =
  if start_slot > end_slot:
    return 0.Gwei
  let current_epoch = balance_source.slot.epoch()
  if is_full_validator_set_covered(start_slot, end_slot):
    var cache: StateCache
    return get_total_active_balance(balance_source, cache)
  var participants: HashSet[ValidatorIndex]
  for s in start_slot.uint64 .. end_slot.uint64:
    participants.incl get_supernode_slot_committee(store, Slot(s))
  var active_participants: seq[ValidatorIndex]
  for vidx in participants:
    if vidx.uint64 < balance_source.validators.lenu64 and
        is_active_validator(balance_source.validators.item(vidx), current_epoch):
      active_participants.add vidx
  if active_participants.len == 0:
    return 0.Gwei
  get_total_balance(balance_source, active_participants)

func get_supernode_equivocation_score*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    start_slot, end_slot: Slot): Gwei =
  if start_slot > end_slot:
    return 0.Gwei
  let
    store = fcr_store.store
    equivocators = get_supernode_equivocating_indices(fcr_store)
    balance_epoch = balance_source.slot.epoch()
  var committee_indices: HashSet[ValidatorIndex]
  for s in start_slot.uint64 .. end_slot.uint64:
    committee_indices.incl get_supernode_slot_committee(store, Slot(s))
  var total = 0.Gwei
  for vidx in committee_indices:
    if vidx in equivocators and vidx.uint64 < balance_source.validators.lenu64:
      let v = balance_source.validators.item(vidx)
      if is_active_validator(v, balance_epoch):
        total += v.effective_balance
  total

func compute_supernode_adversarial_weight*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    start_slot, end_slot: Slot): Gwei =
  let
    maximum_weight = compute_supernode_committee_weight_between_slots(
      fcr_store.store, balance_source, start_slot, end_slot)
    max_adversarial_weight =
      (maximum_weight.uint64 div 100'u64) *
      fcr_store.confirmation_byzantine_threshold
    equivocation_score = get_supernode_equivocation_score(
      fcr_store, balance_source, start_slot, end_slot).uint64
  Gwei(satSub(max_adversarial_weight, equivocation_score))

func get_supernode_adversarial_weight*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    block_root: Eth2Digest): Gwei =
  let
    store = fcr_store.store
    current_slot = store.current_slot
    blck = store.blocks.getOrDefault(block_root)
    blckEpoch = blck.slot.epoch()
    parentEpoch = get_block_epoch(store, blck.parent_root)
    start_slot =
      if blckEpoch > parentEpoch: blckEpoch.start_slot()
      else: blck.slot
  if current_slot == GENESIS_SLOT:
    return 0.Gwei
  compute_supernode_adversarial_weight(
    fcr_store, balance_source, start_slot, current_slot - 1)

func compute_supernode_empty_slot_support_discount*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    block_root: Eth2Digest): Gwei =
  let
    store = fcr_store.store
    blck = store.blocks.getOrDefault(block_root)
    parent_block = store.blocks.getOrDefault(blck.parent_root)
  if parent_block.slot + 1 >= blck.slot:
    return 0.Gwei
  var nodes: HashSet[PqDasForkChoiceNode]
  nodes.incl get_node_for_root(blck.parent_root)
  nodes.incl PqDasForkChoiceNode(
    root: blck.parent_root, payload_status: PAYLOAD_STATUS_FULL)
  let
    parent_support = get_supernode_node_support_between_slots(
      fcr_store, balance_source, nodes,
      parent_block.slot + 1, blck.slot - 1).uint64
    adversarial_weight = compute_supernode_adversarial_weight(
      fcr_store, balance_source,
      parent_block.slot + 1, blck.slot - 1).uint64
  Gwei(satSub(parent_support, adversarial_weight))

func compute_supernode_proposer_score*(balance_source: pq_das.BeaconState): Gwei =
  ## Full-slot proposer boost equivalent (MUST NOT divide by S!).
  let epoch = balance_source.slot.epoch()
  var total = 0.Gwei
  for v in balance_source.validators:
    if is_active_validator(v, epoch) and not v.slashed:
      total += v.effective_balance
  total = max(EFFECTIVE_BALANCE_INCREMENT.Gwei, total)
  let full_slot_weight = total.uint64 div SLOTS_PER_EPOCH
  Gwei((full_slot_weight * PROPOSER_SCORE_BOOST) div 100'u64)

func compute_supernode_sampling_margin*(
    balance_source: pq_das.BeaconState,
    start_slot, end_slot: Slot): Gwei =
  ## Finite-sample concentration buffer between unsampled 128-subnet broadcast
  ## and secret 1/S audited committee; collapses to 0 when S <= 1.
  if start_slot > end_slot:
    return 0.Gwei
  var cache: StateCache
  let s = get_committee_count_per_slot(
    balance_source, balance_source.slot.epoch(), cache)
  if s <= 1'u64:
    return 0.Gwei
  let
    num_slots = end_slot.uint64 - start_slot.uint64 + 1'u64
    single_slot_weight =
      get_total_active_balance(balance_source, cache).uint64 div SLOTS_PER_EPOCH
    sqrt_slots_scaled = integer_squareroot(
      num_slots * SUPERNODE_SAMPLING_MARGIN_SCALE)
  Gwei((single_slot_weight * SUPERNODE_SAMPLING_MARGIN_BPS * sqrt_slots_scaled) div
    (SUPERNODE_SAMPLING_MARGIN_SCALE * 100'u64))

func compute_supernode_safety_threshold*(
    fcr_store: SupernodeFastConfirmationStore,
    block_root: Eth2Digest,
    balance_source: pq_das.BeaconState): Gwei =
  let
    store = fcr_store.store
    current_slot = store.current_slot
    blck = store.blocks.getOrDefault(block_root)
    parent_block = store.blocks.getOrDefault(blck.parent_root)
    proposer_score = compute_supernode_proposer_score(balance_source).uint64
  if current_slot == GENESIS_SLOT or parent_block.slot + 1 > current_slot - 1:
    return Gwei(proposer_score div 2'u64)
  let
    start_slot = parent_block.slot + 1
    end_slot = current_slot - 1
    maximum_support = compute_supernode_committee_weight_between_slots(
      store, balance_source, start_slot, end_slot).uint64
    support_discount = min(
      maximum_support,
      compute_supernode_empty_slot_support_discount(
        fcr_store, balance_source, block_root).uint64)
    adversarial_weight = get_supernode_adversarial_weight(
      fcr_store, balance_source, block_root).uint64
    sampling_margin = compute_supernode_sampling_margin(
      balance_source, start_slot, end_slot).uint64
    base_threshold =
      (maximum_support + proposer_score + 2'u64 * adversarial_weight -
        support_discount) div 2'u64
  Gwei(base_threshold + sampling_margin)

func is_supernode_one_confirmed*(
    fcr_store: SupernodeFastConfirmationStore,
    balance_source: pq_das.BeaconState,
    block_root: Eth2Digest): bool =
  let
    support = get_supernode_attestation_score(
      fcr_store, get_node_for_root(block_root), balance_source)
    threshold = compute_supernode_safety_threshold(
      fcr_store, block_root, balance_source)
  support > threshold

func is_supernode_confirmed_chain_safe*(
    fcr_store: SupernodeFastConfirmationStore,
    confirmed_root: Eth2Digest): bool =
  let
    store = fcr_store.store
    effective_justified = fcr_store.current_epoch_observed_justified_checkpoint
  if effective_justified != get_checkpoint_for_block(
      store, confirmed_root, effective_justified.epoch):
    return false
  let
    current_epoch = get_current_store_epoch(store)
    start_root_exclusive =
      if effective_justified.epoch + 1 >= current_epoch:
        effective_justified.root
      else:
        let
          prev_epoch_start_slot = Epoch(satSub(current_epoch.uint64, 1)).start_slot()
          anc = get_ancestor_root(store, confirmed_root, prev_epoch_start_slot)
        if get_block_epoch(store, anc) + 1 == current_epoch:
          store.blocks.getOrDefault(anc).parent_root
        else:
          anc
    balance_source = get_pulled_up_head_state(store)
  if balance_source.isNil:
    return false
  for root in get_ancestor_roots(store, confirmed_root, start_root_exclusive):
    if not is_supernode_one_confirmed(fcr_store, balance_source[], root):
      return false
  true

func get_supernode_current_target_score*(
    fcr_store: SupernodeFastConfirmationStore): Gwei =
  let
    store = fcr_store.store
    state = get_pulled_up_head_state(store)
    target = get_checkpoint_for_block(
      store, store.head_root, state.current_round_start_epoch)
    equivocators = get_supernode_equivocating_indices(fcr_store)
    epoch = state.slot.epoch()
  if target notin fcr_store.supernode_target_votes:
    return 0.Gwei
  let voters = fcr_store.supernode_target_votes.getOrDefault(target)
  var active_voters: seq[ValidatorIndex]
  for vidx in voters:
    if vidx.uint64 < state.validators.lenu64 and vidx notin equivocators:
      let v = state.validators.item(vidx)
      if is_active_validator(v, epoch) and not v.slashed:
        active_voters.add vidx
  if active_voters.len == 0:
    return 0.Gwei
  get_total_balance(state[], active_voters)

func compute_supernode_honest_ffg_support*(
    fcr_store: SupernodeFastConfirmationStore): Gwei =
  let
    store = fcr_store.store
    current_slot = store.current_slot
    current_epoch = current_slot.epoch()
    balance_source = get_pulled_up_head_state(store)
    round_start_epoch = balance_source[].current_round_start_epoch
  var cache: StateCache
  let
    total_active_balance = get_total_active_balance(balance_source[], cache).uint64
    ffg_support = get_supernode_current_target_score(fcr_store).uint64
    round_start_slot = round_start_epoch.start_slot()

  if current_epoch == round_start_epoch:
    let (ffg_weight_till_now, adversarial_weight) =
      if current_slot > round_start_slot:
        (compute_supernode_committee_weight_between_slots(
            store, balance_source[], round_start_slot, current_slot - 1).uint64,
         compute_supernode_adversarial_weight(
            fcr_store, balance_source[], round_start_slot, current_slot - 1).uint64)
      else:
        (0'u64, 0'u64)
    let
      remaining_ffg_weight = satSub(total_active_balance, ffg_weight_till_now)
      remaining_honest_weight =
        (remaining_ffg_weight div 100'u64) *
        (100'u64 - fcr_store.confirmation_byzantine_threshold)
      min_honest_support = satSub(ffg_support, adversarial_weight)
    return Gwei(min_honest_support + remaining_honest_weight)

  let
    full_epoch_end = round_start_slot + SLOTS_PER_EPOCH - 1
    adversarial_weight = compute_supernode_adversarial_weight(
      fcr_store, balance_source[], round_start_slot, full_epoch_end).uint64
  Gwei(satSub(ffg_support, adversarial_weight))

func will_supernode_no_conflicting_checkpoint_be_justified*(
    fcr_store: SupernodeFastConfirmationStore): bool =
  let
    store = fcr_store.store
    state = get_pulled_up_head_state(store)
    target = get_checkpoint_for_block(
      store, store.head_root, state.current_round_start_epoch)
  if target == store.unrealized_justified_checkpoint or
      target == fcr_store.supernode_justified_checkpoint:
    return true
  var cache: StateCache
  let
    total_active_balance = get_total_active_balance(state[], cache).uint64
    honest_ffg_support = compute_supernode_honest_ffg_support(fcr_store).uint64
  3'u64 * honest_ffg_support > total_active_balance

func will_supernode_current_target_be_justified*(
    fcr_store: SupernodeFastConfirmationStore): bool =
  let
    store = fcr_store.store
    state = get_pulled_up_head_state(store)
    target = get_checkpoint_for_block(
      store, store.head_root, state.current_round_start_epoch)
  if target == store.unrealized_justified_checkpoint or
      target == fcr_store.supernode_justified_checkpoint:
    return true
  var cache: StateCache
  let
    total_active_balance = get_total_active_balance(state[], cache).uint64
    honest_ffg_support = compute_supernode_honest_ffg_support(fcr_store).uint64
  3'u64 * honest_ffg_support >= 2'u64 * total_active_balance

func get_supernode_effective_justified_checkpoint*(
    fcr_store: SupernodeFastConfirmationStore): Checkpoint =
  let store = fcr_store.store
  if fcr_store.supernode_justified_checkpoint.epoch >
      store.unrealized_justified_checkpoint.epoch:
    fcr_store.supernode_justified_checkpoint
  else:
    store.unrealized_justified_checkpoint

proc update_supernode_fast_confirmation_variables*(
    fcr_store: var SupernodeFastConfirmationStore) =
  let store = fcr_store.store
  fcr_store.previous_slot_head = fcr_store.current_slot_head
  fcr_store.current_slot_head = store.head_root
  let effective_justified =
    get_supernode_effective_justified_checkpoint(fcr_store)
  if store.current_slot.is_epoch():
    fcr_store.previous_epoch_observed_justified_checkpoint =
      fcr_store.current_epoch_observed_justified_checkpoint
    fcr_store.current_epoch_observed_justified_checkpoint =
      fcr_store.previous_epoch_greatest_justified_checkpoint
  if effective_justified.epoch >
      fcr_store.previous_epoch_greatest_justified_checkpoint.epoch:
    fcr_store.previous_epoch_greatest_justified_checkpoint = effective_justified

func find_supernode_latest_confirmed_descendant*(
    fcr_store: SupernodeFastConfirmationStore,
    latest_confirmed_root: Eth2Digest): Eth2Digest =
  let
    store = fcr_store.store
    head = store.head_root
    head_state = get_pulled_up_head_state(store)
    round_start_epoch = head_state.current_round_start_epoch
  var confirmed_root = latest_confirmed_root
  let canonical_roots = get_ancestor_roots(store, head, confirmed_root)
  if canonical_roots.len == 0:
    return confirmed_root

  if get_block_epoch(store, confirmed_root) < round_start_epoch:
    if not (store.current_slot.is_epoch() or
        will_supernode_no_conflicting_checkpoint_be_justified(fcr_store)):
      return confirmed_root

  var
    tentative_confirmed_root = confirmed_root
    checked_current_round_ffg = false
  for block_root in canonical_roots:
    if get_block_epoch(store, block_root) >= round_start_epoch and
        not checked_current_round_ffg:
      if not will_supernode_current_target_be_justified(fcr_store):
        break
      checked_current_round_ffg = true
    if not is_supernode_one_confirmed(fcr_store, head_state[], block_root):
      break
    tentative_confirmed_root = block_root

  if tentative_confirmed_root != confirmed_root:
    if get_block_epoch(store, tentative_confirmed_root) >= round_start_epoch or
        store.current_slot.is_epoch() or
        will_supernode_no_conflicting_checkpoint_be_justified(fcr_store):
      confirmed_root = tentative_confirmed_root
  confirmed_root

func get_supernode_latest_confirmed*(
    fcr_store: SupernodeFastConfirmationStore): Eth2Digest =
  let
    store = fcr_store.store
    head = store.head_root
    head_state = get_pulled_up_head_state(store)
    current_epoch = get_current_store_epoch(store)
    effective_justified =
      get_supernode_effective_justified_checkpoint(fcr_store)
    is_epoch_start = store.current_slot.is_epoch()
  var confirmed_root = fcr_store.confirmed_root

  if get_block_epoch(store, confirmed_root) + 1 < current_epoch or
      not is_ancestor(store, head, confirmed_root) or
      (is_epoch_start and confirmed_root != store.finalized_checkpoint.root and
       not is_supernode_confirmed_chain_safe(fcr_store, confirmed_root)):
    confirmed_root = store.finalized_checkpoint.root

  if is_epoch_start and effective_justified.root in store.blocks and
      is_ancestor(store, head, effective_justified.root):
    if effective_justified.epoch + 1 == current_epoch and
        get_block_slot(store, confirmed_root) <
        get_block_slot(store, effective_justified.root):
      confirmed_root = effective_justified.root
    elif current_epoch > GENESIS_EPOCH and
        get_block_epoch(store, confirmed_root) + 1 < current_epoch and
        effective_justified.epoch >= head_state.current_round_start_epoch:
      let
        prev_epoch_end_slot = current_epoch.start_slot() - 1
        prev_epoch_head = get_ancestor_root(store, head, prev_epoch_end_slot)
      if get_block_epoch(store, prev_epoch_head) + 1 == current_epoch and
          is_supernode_confirmed_chain_safe(fcr_store, prev_epoch_head):
        confirmed_root = prev_epoch_head

  if get_block_epoch(store, confirmed_root) + 1 >= current_epoch:
    return find_supernode_latest_confirmed_descendant(fcr_store, confirmed_root)
  confirmed_root

proc on_supernode_single_attestation*(
    fcr_store: var SupernodeFastConfirmationStore,
    single_attestation: PqDasSingleAttestation,
    skipSigVerify = false): Result[Opt[pq_das.AttesterSlashing], cstring] =
  ## Ingest a verified unsampled SingleAttestation from any of the 128 subnets
  ## WITHOUT mutating canonical `fcr_store.store.latest_messages`.
  let
    store = fcr_store.store
    data = single_attestation.data
    attester_index = ValidatorIndex.init(single_attestation.attester_index).valueOr:
      return err("supernode: invalid attester index")
    att_epoch = data.slot.epoch()

  if att_epoch < store.cfg.PQ_DAS_FORK_EPOCH:
    return err("supernode: pre-fork attestation")
  if data.target.epoch < store.cfg.PQ_DAS_FORK_EPOCH or
      data.target.epoch > att_epoch:
    return err("supernode: invalid target epoch")
  if data.slot > store.current_slot:
    return err("supernode: future slot")
  if data.beacon_block_root notin store.blocks or
      data.target.root notin store.blocks:
    return err("supernode: unknown block or target")
  let block_slot = get_block_slot(store, data.beacon_block_root)
  if block_slot > data.slot:
    return err("supernode: block slot after attestation slot")
  if data.index notin [0'u64, 1'u64]:
    return err("supernode: invalid data index")
  if block_slot == data.slot and data.index != 0:
    return err("supernode: same-slot attestation must have index 0")
  if data.index == 1 and not is_payload_verified(store, data.beacon_block_root):
    return err("supernode: unverified payload")
  if data.target.root != get_checkpoint_block(
      store, data.beacon_block_root, data.target.epoch):
    return err("supernode: target root mismatch")

  let att_state =
    if data.beacon_block_root in store.block_states:
      store.block_states.getOrDefault(data.beacon_block_root)
    else:
      get_pulled_up_head_state(store)
  if att_state.isNil:
    return err("supernode: missing attestation state")
  var cache: StateCache
  let committees_per_slot = get_committee_count_per_slot(
    att_state[], att_epoch, cache)
  if single_attestation.committee_index >= committees_per_slot:
    return err("supernode: committee index out of range")
  let committee = get_beacon_committee(
    att_state[], data.slot, single_attestation.committee_index, cache)
  if attester_index notin committee:
    return err("supernode: attester not in committee")

  if not skipSigVerify and not verify_validator_signature(
      att_state[], single_attestation.attester_index, att_epoch, data,
      DOMAIN_BEACON_ATTESTER, single_attestation.signature):
    return err("supernode: invalid signature")

  let epoch_key = (att_epoch, attester_index)
  fcr_store.epoch_evidence.withValue(epoch_key, prev):
    if is_slashable_attestation_data_pq_das(prev[].data, data):
      fcr_store.gossip_equivocating_indices.incl attester_index
      return ok(Opt.some(build_single_attester_slashing(
        single_attestation.attester_index,
        prev[].data, prev[].signature, data, single_attestation.signature)))

  fcr_store.round_evidence.withValue(attester_index, perVal):
    for prev in perVal[].values:
      if is_slashable_attestation_data_pq_das(prev.data, data) or
          is_slashable_attestation_data_pq_das(data, prev.data):
        fcr_store.gossip_equivocating_indices.incl attester_index
        return ok(Opt.some(build_single_attester_slashing(
          single_attestation.attester_index,
          prev.data, prev.signature, data, single_attestation.signature)))

  if epoch_key notin fcr_store.epoch_evidence:
    fcr_store.epoch_evidence[epoch_key] = PqDasEvidenceEntry(
      data: data, signature: single_attestation.signature)
  if attester_index notin fcr_store.round_evidence:
    fcr_store.round_evidence[attester_index] =
      initTable[Epoch, PqDasEvidenceEntry]()
  fcr_store.round_evidence.withValue(attester_index, perVal):
    if data.target.epoch notin perVal[]:
      perVal[][data.target.epoch] = PqDasEvidenceEntry(
        data: data, signature: single_attestation.signature)

  if attester_index in get_supernode_equivocating_indices(fcr_store):
    return ok(Opt.none(pq_das.AttesterSlashing))

  let prevMsg = fcr_store.gossip_latest_messages.getOrDefault(attester_index)
  if attester_index notin fcr_store.gossip_latest_messages or
      data.slot > prevMsg.slot:
    fcr_store.gossip_latest_messages[attester_index] = PqDasLatestMessage(
      slot: data.slot,
      root: data.beacon_block_root,
      payload_present: data.index == 1)

  if data.source == att_state.current_justified_checkpoint:
    if data.target notin fcr_store.supernode_target_votes:
      fcr_store.supernode_target_votes[data.target] = initHashSet[ValidatorIndex]()
    fcr_store.supernode_target_votes.withValue(data.target, voters):
      voters[].incl attester_index
      let equivocators = get_supernode_equivocating_indices(fcr_store)
      var cleanVoters: HashSet[ValidatorIndex]
      for v in voters[]:
        if v notin equivocators:
          cleanVoters.incl v
      if data.target.epoch > fcr_store.supernode_justified_checkpoint.epoch and
          is_supernode_ffg_confirmed(att_state[], cleanVoters):
        fcr_store.supernode_justified_checkpoint = data.target

  ok(Opt.none(pq_das.AttesterSlashing))

proc on_supernode_fast_confirmation*(
    fcr_store: var SupernodeFastConfirmationStore) =
  update_supernode_fast_confirmation_variables(fcr_store)
  fcr_store.confirmed_root = get_supernode_latest_confirmed(fcr_store)

func get_supernode_safe_execution_block_hash*(
    fcr_store: SupernodeFastConfirmationStore): Eth2Digest =
  fcr_store.store.blocks.getOrDefault(fcr_store.confirmed_root).
    body.signed_execution_payload_bid.message.parent_block_hash
