# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

# Minimal preset - PQ-DAS
const
  # Misc
  # ---------------------------------------------------------------
  # [customized] 2**3 (= 8) validators
  PTC_SIZE_PQ_DAS*: uint64 = 8
  # [customized] 2**5 (= 32) target audited attesters per epoch
  TARGET_AUDITED_ATTESTERS_PER_EPOCH*: uint64 = 32
  # [customized] 2**6 (= 64) max audit committees per slot
  MAX_COMMITTEES_PER_SLOT_PQ_DAS*: uint64 = 64
  # 1 audited slot max per block (strict inclusion_delay == 1; no rollover)
  MAX_AUDITED_SLOTS_PER_BLOCK*: uint64 = 1
  # 3 * S epochs per FFG round timeout
  FFG_ROUND_TIMEOUT_MULTIPLIER*: uint64 = 3
  # 4 rounds before inactivity leak
  MIN_ROUNDS_TO_INACTIVITY_PENALTY*: uint64 = 4

  # Max operations per block
  # ---------------------------------------------------------------
  # 2**4 (= 16)
  MAX_ATTESTATIONS_PQ_DAS*: uint64 = 16
  # [customized] 2**7 (= 128) signatures
  MAX_ATTESTATION_SIGNATURES_PER_BLOCK_PQ_DAS*: uint64 = 128
  # [customized] 2**6 (= 64) signatures
  MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK_PQ_DAS*: uint64 = 64
  # [customized] 2**5 (= 32) attester slashings
  MAX_ATTESTER_SLASHINGS_PQ_DAS*: uint64 = 32

  # Execution
  # ---------------------------------------------------------------
  # 2**10 (= 1,024)
  MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD_PQ_DAS*: uint64 = 1024
  # 2**10 (= 1,024)
  MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD_PQ_DAS*: uint64 = 1024
