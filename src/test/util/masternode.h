// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_UTIL_MASTERNODE_H
#define BITCOIN_TEST_UTIL_MASTERNODE_H

#include <bls/bls.h>
#include <coins.h>
#include <consensus/amount.h>
#include <evo/dmn_types.h>
#include <evo/providertx.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>

#include <map>
#include <optional>
#include <stdint.h>
#include <vector>

class ChainstateManager;

using SimpleUTXOMap = std::map<COutPoint, Coin>;

SimpleUTXOMap BuildSimpleUtxoMap(const std::vector<CTransactionRef>& txs);
SimpleUTXOMap FundTransaction(const ChainstateManager& chainman, CMutableTransaction& tx, SimpleUTXOMap& utxos,
                              const CScript& script_payout, CAmount amount);
//! Overload for payout scripts that cannot receive the change, e.g. an OP_RETURN burn.
SimpleUTXOMap FundTransaction(const ChainstateManager& chainman, CMutableTransaction& tx, SimpleUTXOMap& utxos,
                              const CScript& script_payout, CAmount amount, const CScript& script_change);
void SignTransaction(CMutableTransaction& tx, const SimpleUTXOMap& coins, const CKey& coinbase_key);
CMutableTransaction CreateProRegTx(const ChainstateManager& chainman, SimpleUTXOMap& utxos, int port,
                                   const CScript& script_payout, const CKey& coinbase_key, CKey& owner_key_ret,
                                   CBLSSecretKey& operator_key_ret);
//! Overload registering the given keys, for chains that must be the same in every run.
CMutableTransaction CreateProRegTx(const ChainstateManager& chainman, SimpleUTXOMap& utxos, int port,
                                   const CScript& script_payout, const CKey& coinbase_key, const CKey& owner_key,
                                   const CBLSSecretKey& operator_key, MnType type = MnType::Regular);
CScript GenerateRandomAddress();

using Bls24Secret = bls24::SecretKeyPtr;

/** Provider transactions of any version, with or without a BLS24-509 operator key, valid or not */
struct ProviderTxBuilder {
    struct Operator {
        CBLSSecretKey bls12;
        Bls24Secret bls24;

        static Operator Make();
        ProvenOperatorKey Proven() const;
    };

    struct Node {
        uint256 hash;
        CKey owner;
        Operator op;
    };

    //! A masternode of two owners, who sign together
    struct SharedNode {
        uint256 hash;
        std::vector<CKey> owners;
        Operator op;
    };

    ProviderTxBuilder(const ChainstateManager& chainman, SimpleUTXOMap& utxos, const CKey& coinbase_key) :
        m_builder_chainman{chainman}, m_builder_utxos{utxos}, m_builder_key{coinbase_key}
    {
    }

    //! Relayed transactions need one; CreateBlock() leaves it out of the masternode's payment, so mined ones have none
    CAmount fee{0};

    CMutableTransaction Register(uint16_t version, int port, const CKey& owner, const Operator& op,
                                 const std::optional<ProvenOperatorKey>& key, MnType type = MnType::Regular);
    CMutableTransaction UpdateService(const uint256& hash, uint16_t version, int port, const CBLSSecretKey& bls12,
                                      const Bls24Secret& bls24, const std::optional<ProvenOperatorKey>& key);
    CMutableTransaction UpdateRegistrar(const Node& node, uint16_t version, const CBLSSecretKey& bls12,
                                        const std::optional<ProvenOperatorKey>& key);
    CMutableTransaction RegisterShared(uint16_t version, int port, const std::vector<CKey>& owners, const Operator& op,
                                       const std::optional<ProvenOperatorKey>& key);
    CMutableTransaction UpdateSharedRegistrar(const SharedNode& node, uint16_t version, const CBLSSecretKey& bls12,
                                              const std::optional<ProvenOperatorKey>& key);
    CMutableTransaction Revoke(const uint256& hash, uint16_t version, const CBLSSecretKey& key);
    CMutableTransaction Revoke(const uint256& hash, uint16_t version, const Bls24Secret& key);

private:
    template <typename Payload, typename Sign>
    CMutableTransaction Build(Payload payload, const Sign& sign, CAmount amount = 1 * COIN,
                              const CScript& script = GenerateRandomAddress());

    const ChainstateManager& m_builder_chainman;
    SimpleUTXOMap& m_builder_utxos;
    const CKey& m_builder_key;
};

#endif // BITCOIN_TEST_UTIL_MASTERNODE_H
