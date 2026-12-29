# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}
{.used.}

import
  std/[os, sets],
  unittest2,
  stew/byteutils,
  ../beacon_chain/spec/[beaconstate, crypto, forks, helpers, signatures, validator],
  ../beacon_chain/spec/eth2_apis/eth2_rest_json_serialization,
  ../beacon_chain/el/engine_api_conversions,
  ../beacon_chain/validators/[block_payloads, slashing_protection],
  ../beacon_chain/consensus_object_pools/pq_attestation_pool,
  ../beacon_chain/rpc/rest_beacon_api

proc makeBlsKey(tag: string): tuple[priv: ValidatorPrivKey, pub: ValidatorPubKey] =
  var seed = eth2digest(tag.toBytes)
  seed.data[0] = (seed.data[0] and 0x3f'u8) or 1'u8
  seed.data[31] = (seed.data[31] and 0x3f'u8) or 1'u8
  let priv = ValidatorPrivKey.fromRaw(seed.data).expect("bls priv")
  (priv, priv.toPubKey().toPubKey())

proc makeXmssSig(fill: byte): XMSSSignature =
  var res: XMSSSignature
  for b in res.blob.mitems:
    b = fill
  res

proc makeBlsSig(fill: byte): ValidatorSig =
  var raw: array[96, byte]
  for b in raw.mitems:
    b = fill
  ValidatorSig.fromRaw(raw).expect("valid raw bls sig bytes")

proc makeApiState(cfg: RuntimeConfig, numValidators: int, slot: Slot,
                  pqActivationEpoch: Epoch): ref pq_das.BeaconState =
  let state = (ref pq_das.BeaconState)(
    slot: slot,
    fork: cfg.pqDasFork(),
    genesis_validators_root: eth2digest("pq-das-api-gvr".toBytes),
    audited_slots: emptyAuditedSlots(),
    current_ffg_round: 2'u64,
    previous_round_start_epoch: GENESIS_EPOCH,
    current_round_start_epoch: slot.epoch())
  for i in 0 ..< numValidators:
    let (_, pub) = makeBlsKey("pq-das-api-val-" & $i)
    add_validator_to_registry(
      state[], pub, default(Eth2Digest), 32_000_000_000.Gwei)
    state[].validators.mitem(i).activation_epoch = GENESIS_EPOCH
    state[].validators.mitem(i).pq_activation_epoch = pqActivationEpoch
  state

suite "PQ-DAS API, P2P, packing, requests, and slashing protection":
  test "RestPqDasSingleAttestationSubmission JSON & SSZ roundtrips + fromSsz validation":
    let
      blsSig = blsSign(makeBlsKey("sub-bls").priv, eth2digest("msg".toBytes).data).toValidatorSig()
      xmssSig = makeXmssSig(0x42'u8)
      data = AttestationData(slot: 10.Slot, index: 0'u64)

      both = RestPqDasSingleAttestationSubmission(
        committee_index: 2'u64, attester_index: 5'u64, data: data,
        bls_signature: Opt.some(blsSig), xmss_signature: Opt.some(xmssSig))
      blsOnly = RestPqDasSingleAttestationSubmission(
        committee_index: 2'u64, attester_index: 5'u64, data: data,
        bls_signature: Opt.some(blsSig), xmss_signature: Opt.none(XMSSSignature))
      xmssOnly = RestPqDasSingleAttestationSubmission(
        committee_index: 2'u64, attester_index: 5'u64, data: data,
        bls_signature: Opt.none(ValidatorSig), xmss_signature: Opt.some(xmssSig))

    for sub in [both, blsOnly, xmssOnly]:
      let j = RestJson.encode(sub)
      check RestJson.decode(j, RestPqDasSingleAttestationSubmission) == sub

    var blsBytes: ByteList[Limit BLS_SIGNATURE_SIZE]
    for b in blsSig.toRaw(): discard blsBytes.add(b)
    var xmssBytes: ByteList[XMSS_SIGNATURE_SIZE]
    for b in xmssSig.blob: discard xmssBytes.add(b)

    let sszBoth = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data,
      bls_signature: blsBytes, xmss_signature: xmssBytes)
    check:
      SSZ.decode(SSZ.encode(sszBoth), RestPqDasSingleAttestationSubmissionSsz) == sszBoth
      fromSsz(sszBoth).isOk()
      fromSsz(sszBoth).get() == both

    let sszBlsOnly = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data,
      bls_signature: blsBytes)
    check fromSsz(sszBlsOnly).get() == blsOnly

    let sszXmssOnly = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data,
      xmss_signature: xmssBytes)
    check fromSsz(sszXmssOnly).get() == xmssOnly

    # Invalid lengths or both empty rejected
    let sszEmpty = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data)
    check fromSsz(sszEmpty).isErr()

    var badBls: ByteList[Limit BLS_SIGNATURE_SIZE]
    discard badBls.add(0x01'u8)
    let sszBadBls = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data,
      bls_signature: badBls)
    check fromSsz(sszBadBls).isErr()

    var badXmss: ByteList[XMSS_SIGNATURE_SIZE]
    discard badXmss.add(0x02'u8)
    let sszBadXmss = RestPqDasSingleAttestationSubmissionSsz(
      committee_index: 2'u64, attester_index: 5'u64, data: data,
      xmss_signature: badXmss)
    check fromSsz(sszBadXmss).isErr()

  test "selectConsensusAttestation CL selection & multi-epoch FFG rule":
    var cfg = defaultRuntimeConfig
    cfg.PQ_DAS_FORK_EPOCH = GENESIS_EPOCH
    let
      state = makeApiState(cfg, 4, (5.Epoch).start_slot, pqActivationEpoch = 5.Epoch)
      blsSig = blsSign(makeBlsKey("sel-bls").priv, eth2digest("d".toBytes).data).toValidatorSig()
      garbageXmss = makeXmssSig(0xff'u8)
      xmssSig = makeXmssSig(0x33'u8)
      garbageBls = makeBlsSig(0xc0'u8)

    # BLS-active epoch (att_epoch = 4 < pq_activation_epoch = 5): selects BLS, ignores garbage XMSS
    let dataBls = AttestationData(
      slot: (4.Epoch).start_slot,
      target: Checkpoint(epoch: 4.Epoch))
    let selBls = selectConsensusAttestation(
      state[], RestPqDasSingleAttestationSubmission(
        committee_index: 0, attester_index: 0, data: dataBls,
        bls_signature: Opt.some(blsSig),
        xmss_signature: Opt.some(garbageXmss)))
    check:
      selBls.isOk()
      selBls.get().signature == toConsensusSignature(blsSig)
      selectConsensusAttestation(
        state[], RestPqDasSingleAttestationSubmission(
          committee_index: 0, attester_index: 0, data: dataBls,
          xmss_signature: Opt.some(xmssSig))).isErr()

    # Multi-epoch FFG round: target.epoch = 4 < pq_activation_epoch = 5 <= data.slot.epoch = 5
    # MUST use data.slot.epoch -> selects XMSS, ignores garbage BLS
    let dataPq = AttestationData(
      slot: (5.Epoch).start_slot,
      target: Checkpoint(epoch: 4.Epoch))
    let selPq = selectConsensusAttestation(
      state[], RestPqDasSingleAttestationSubmission(
        committee_index: 0, attester_index: 0, data: dataPq,
        bls_signature: Opt.some(garbageBls),
        xmss_signature: Opt.some(xmssSig)))
    check:
      selPq.isOk()
      selPq.get().signature == toConsensusSignature(xmssSig)
      selectConsensusAttestation(
        state[], RestPqDasSingleAttestationSubmission(
          committee_index: 0, attester_index: 0, data: dataPq,
          bls_signature: Opt.some(blsSig))).isErr()

    # Partial batch: item 0 valid, item 1 missing required sig -> indexed error
    let batch = [
      RestPqDasSingleAttestationSubmission(
        committee_index: 0, attester_index: 0, data: dataPq,
        xmss_signature: Opt.some(xmssSig)),
      RestPqDasSingleAttestationSubmission(
        committee_index: 0, attester_index: 0, data: dataPq,
        bls_signature: Opt.some(blsSig))
    ]
    var okCount = 0
    var errIndices: seq[int]
    for i, item in batch:
      if selectConsensusAttestation(state[], item).isOk(): inc okCount
      else: errIndices.add i
    check:
      okCount == 1
      errIndices == @[1]

  test "MetaDataV4, 128-subnet mapping, and 4-subnet subscription":
    var meta = pq_das.MetaDataV4(seq_number: 7'u64, custody_group_count: 4'u64)
    meta.attnets[0] = true
    meta.attnets[127] = true
    let decodedMeta = SSZ.decode(SSZ.encode(meta), pq_das.MetaDataV4)
    check:
      decodedMeta.attnets.len == 128
      decodedMeta.attnets[0]
      decodedMeta.attnets[127]
      not decodedMeta.attnets[64]

    let s1 = compute_subnet_for_attestation_pq_das(4'u64, 0.Slot, 3'u64)
    let s2 = compute_subnet_for_attestation_pq_das(4'u64, 31.Slot, 3'u64)
    check:
      s1 < PQ_DAS_SUBNET_COUNT
      s2 < PQ_DAS_SUBNET_COUNT
      s1 == 3'u64
      s2 == (4'u64 * (31'u64 mod SLOTS_PER_EPOCH) + 3'u64) mod PQ_DAS_SUBNET_COUNT

    var subs: HashSet[uint64]
    for s in compute_subscribed_subnets_pq_das(
        UInt256.fromHex("0x01020304"), 10.Epoch, 3'u64, 256'u64, 4'u64):
      check s < PQ_DAS_SUBNET_COUNT
      subs.incl s
    check subs.len == 4

  test "Attestation pool (att_epoch, attester_index) dedup and compute_block_attestations":
    var cfg = defaultRuntimeConfig
    cfg.PQ_DAS_FORK_EPOCH = GENESIS_EPOCH
    let
      state = makeApiState(cfg, int(SLOTS_PER_EPOCH) * 3, Slot(1), pqActivationEpoch = 10.Epoch)
    var cache: StateCache
    let
      auditSeed = eth2digest("audit-seed".toBytes)
      committeeCount = get_committee_count_per_slot(state[], GENESIS_EPOCH, cache)
      auditedCommittee = compute_audited_committee_index(auditSeed, Slot(0), committeeCount)
      comm = get_beacon_committee(state[], Slot(0), auditedCommittee, cache)
    check comm.len >= 3
    # Give comm[1] higher effective balance than comm[0], and mark comm[2] PQ-active
    state[].validators.mitem(comm[0]).effective_balance = 32_000_000_000.Gwei
    state[].validators.mitem(comm[1]).effective_balance = 64_000_000_000.Gwei
    state[].validators.mitem(comm[2]).effective_balance = 32_000_000_000.Gwei
    state[].validators.mitem(comm[2]).pq_activation_epoch = GENESIS_EPOCH

    var pool = PqDasAttestationPool.init()
    let
      dEp0 = AttestationData(
        slot: Slot(0), index: 0'u64,
        source: state[].current_justified_checkpoint,
        target: Checkpoint(epoch: state[].current_round_start_epoch))
      dEp1 = AttestationData(
        slot: SLOTS_PER_EPOCH.Slot, index: 0'u64,
        source: state[].current_justified_checkpoint,
        target: Checkpoint(epoch: state[].current_round_start_epoch))
      sig = toConsensusSignature(makeBlsSig(0xc0'u8))

    # Same attester in same epoch deduplicated; different epoch same target ALLOWED
    check:
      pool.addSingleAttestation(PqDasSingleAttestation(
        committee_index: auditedCommittee, attester_index: comm[0].uint64, data: dEp0, signature: sig))
      not pool.addSingleAttestation(PqDasSingleAttestation(
        committee_index: auditedCommittee, attester_index: comm[0].uint64, data: dEp0, signature: sig))
      pool.addSingleAttestation(PqDasSingleAttestation(
        committee_index: auditedCommittee, attester_index: comm[0].uint64, data: dEp1, signature: sig))
      pool.singleAttestationCount() == 2

    # compute_block_attestations: secret-audit filter + descending EB + PQ tie-break
    let
      singles = [
        PqDasSingleAttestation(
          committee_index: auditedCommittee, attester_index: comm[0].uint64,
          data: dEp0, signature: sig),
        PqDasSingleAttestation(
          committee_index: auditedCommittee, attester_index: comm[1].uint64,
          data: dEp0, signature: sig),
        PqDasSingleAttestation(
          committee_index: auditedCommittee, attester_index: comm[2].uint64,
          data: dEp0, signature: sig),
      ]
      packed = compute_block_attestations(
        cfg, state[], Slot(0), auditSeed, singles, @[], cache,
        checkSignature = false)
    check:
      packed.len == 1
      packed[0].signature.len == 3

    # Slashing signature budget exhausts available attestation budget
    var bigSlashing: pq_das.AttesterSlashing
    for i in 0'u64 ..< MAX_ATTESTATION_SIGNATURES_PER_BLOCK_PQ_DAS:
      bigSlashing.attestation_1.attesting_indices.add(i)
    let emptyPacked = compute_block_attestations(
      cfg, state[], Slot(0), auditSeed, singles, @[bigSlashing], cache,
      checkSignature = false)
    check emptyPacked.len == 0

  test "decodePqDasExecutionRequests and asEngineExecutionRequests (0x05 & 0x06)":
    var reqs: pq_das.ExecutionRequests
    var vReq = pq_das.ValidatorPQRegistrationRequest()
    vReq.source_address.data[0] = 0xaa'u8
    vReq.validator_pubkey.blob[0] = 0xbb'u8
    vReq.pq_data.data[0] = 0xcc'u8
    reqs.validator_pq_registrations.add vReq

    var bReq = pq_das.BuilderPQRegistrationRequest()
    bReq.source_address.data[0] = 0x11'u8
    bReq.builder_pubkey.blob[0] = 0x22'u8
    bReq.pq_data.data[0] = 0x33'u8
    reqs.builder_pq_registrations.add bReq

    let engineReqs = reqs.asEngineExecutionRequests()
    check engineReqs.len == 2
    check engineReqs[0][0] == VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE
    check engineReqs[0].len == 1 + 148
    check engineReqs[1][0] == BUILDER_PQ_REGISTRATION_REQUEST_TYPE
    check engineReqs[1].len == 1 + 108

    let decoded = decodePqDasExecutionRequests(engineReqs)
    check:
      decoded.isOk()
      decoded.get() == reqs

  test "3-clause PQ-DAS slashing protection":
    let
      tmpDir = getTempDir() / "pq_das_slash_test"
      gvr = eth2digest("slash-gvr".toBytes)
      (_, pub) = makeBlsKey("slash-val")
    os.removeDir(tmpDir)
    os.createDir(tmpDir)
    let db = SlashingProtectionDB.init(gvr, tmpDir, "slash_db")
    let
      data1 = eth2digest("data1".toBytes)
      data2 = eth2digest("data2".toBytes)
      ffgA = eth2digest("ffg-s1-t5".toBytes)
      ffgB = eth2digest("ffg-s2-t5".toBytes)
      sr = eth2digest("sr".toBytes)

    # First vote: att_epoch=5, source=1, target=5
    check db.registerPqDasAttestation(
      0.ValidatorIndex, pub, 5.Epoch, 1.Epoch, 5.Epoch, data1, ffgA, sr).isOk()
    # Clause 1: same-epoch equivocation rejected
    check db.checkSlashablePqDasAttestation(
      0.ValidatorIndex, pub, 5.Epoch, 1.Epoch, 5.Epoch, data2, ffgA).isErr()
    # Honest multi-epoch re-vote: DIFFERENT att_epoch=6, IDENTICAL (source=1, target=5, ffgA) ALLOWED
    check db.registerPqDasAttestation(
      0.ValidatorIndex, pub, 6.Epoch, 1.Epoch, 5.Epoch, data2, ffgA, sr).isOk()
    # Clause 2: FFG double vote (same target=5, different source/ffgRoot) rejected
    check db.checkSlashablePqDasAttestation(
      0.ValidatorIndex, pub, 7.Epoch, 2.Epoch, 5.Epoch, data2, ffgB).isErr()
    # Clause 3: surround vote (0..6 surrounds 1..5) and surrounded vote (2..4 surrounded by 1..5) rejected
    check db.checkSlashablePqDasAttestation(
      0.ValidatorIndex, pub, 8.Epoch, 0.Epoch, 6.Epoch, data2, eth2digest("ffg-0-6".toBytes)).isErr()
    check db.checkSlashablePqDasAttestation(
      0.ValidatorIndex, pub, 9.Epoch, 2.Epoch, 4.Epoch, data2, eth2digest("ffg-2-4".toBytes)).isErr()
    db.close()
    os.removeDir(tmpDir)
