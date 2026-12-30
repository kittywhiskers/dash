Version 4 provider transactions
-------------------------------

- Provider transactions have a version 4, which gives a masternode an operator key on BLS24-509 next to its key on
  BLS12-381. It is active with the `pqai` deployment, which has no start date on mainnet and testnet. The format is
  not final until it has one.
- Once `pqai` is active:
  - a new masternode is registered with version 4 and has both keys;
  - an existing masternode keeps working with the version it has. Its operator raises it to version 4 with a service
    update, or its owner with a registrar update, without a PoSe ban;
  - a masternode of version 4 cannot return to a lower version, and only its BLS24-509 key signs the service updates
    and the revocation of its operator;
  - another operator can be appointed only with version 4 and both keys.
- A BLS24-509 key is registered with a proof of possession, and belongs to one masternode.

Quorums on BLS24-509
--------------------

- Devnets and regtest have quorum types on BLS24-509 (dashpay/dips#201): `llmq_devnet_bls24`,
  `llmq_devnet_dip0024_bls24` and `llmq_devnet_platform_bls24`, and `llmq_test_bls24`, `llmq_test_dip0024_bls24` and
  `llmq_test_platform_bls24`. They are active with the `pqai2` deployment. Mainnet and testnet have none.
- These types draw only masternodes with a BLS24-509 key, and none while fewer than four fifths of the masternodes
  they draw from have one.
- They sign the requests given to them with `quorum sign`. They sign no ChainLock, InstantSend lock, EHF signal or
  Platform request.

New settings
------------

- `-masternodebls24privkey=<hex>` gives a masternode its operator's BLS24-509 secret key. It is required to take part
  in the quorums on that curve, and requires `-masternodeblsprivkey`.

New RPCs
--------

- `bls generate_bls24` returns a BLS24-509 key pair, its proof of possession, and `operatorKeyBls24`, the public key
  and the proof in the form in which the other RPCs take them.

Updated RPCs
------------

- `protx register`, `register_fund`, `register_prepare`, their `_evo` variants, `shared_register_prepare`,
  `update_registrar` and `shared_update_registrar_prepare` have a new last argument, `operatorKeyBls24`.
- `protx update_service` and `update_service_evo` have a new last argument, `newOperatorKeyBls24`, the secret key with
  which the operator raises the masternode to version 4.
- `protx update_service`, `update_service_evo` and `revoke` take the operator's BLS24-509 secret key for a masternode
  of version 4.
- The state of a masternode of version 4 has `pubKeyOperatorBls24`.
- `masternode status` has `bls24OperatorKey`, with the registered key and the one the node holds.
- `quorum sign`, `getrecsig` and `verify`, and the ZMQ topic `rawrecoveredsig`, have 64-byte signatures for a quorum on
  BLS24-509. The public keys in `quorum info` have 256 bytes.

P2P and network changes
-----------------------

- Batches of signature shares of a quorum on BLS24-509 travel in the new message `qbsigs24`.
