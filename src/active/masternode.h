// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ACTIVE_MASTERNODE_H
#define BITCOIN_ACTIVE_MASTERNODE_H

#include <bls/bls.h>
#include <llmq/dkgkeys.h>
#include <llmq/keys.h>

#include <netaddress.h>
#include <primitives/transaction.h>
#include <sync.h>
#include <uint256.h>

#include <stddef.h>
#include <optional>
#include <stdint.h>
#include <string>
#include <vector>

class CBlockIndex;

class CConnman;
class CDeterministicMNManager;

class CActiveMasternodeManager
{
private:
    CConnman& m_connman;
    CDeterministicMNManager& m_dmnman;
    const CBLSPublicKey m_operator_pk;
    const llmq::QuorumSecKey m_operator_sk;
    //! The operator's key on BLS24-509, none without -masternodebls24privkey. Set once, before the node acts as a
    //! masternode.
    llmq::QuorumSecKey m_operator_sk_bls24;
    bls24::EncodedPublicKey m_operator_pk_bls24;

private:
    enum class MasternodeState {
        WAITING_FOR_PROTX,
        POSE_BANNED,
        REMOVED,
        OPERATOR_KEY_CHANGED,
        PROTX_IP_CHANGED,
        READY,
        SOME_ERROR,
    };

    mutable SharedMutex cs;
    COutPoint m_outpoint GUARDED_BY(cs);
    CService m_service GUARDED_BY(cs);
    MasternodeState m_state GUARDED_BY(cs){MasternodeState::WAITING_FOR_PROTX};
    std::string m_error GUARDED_BY(cs);
    uint256 m_protx_hash GUARDED_BY(cs);

public:
    CActiveMasternodeManager() = delete;
    CActiveMasternodeManager(const CActiveMasternodeManager&) = delete;
    CActiveMasternodeManager& operator=(const CActiveMasternodeManager&) = delete;
    explicit CActiveMasternodeManager(CConnman& connman, CDeterministicMNManager& dmnman, const CBLSSecretKey& sk);
    ~CActiveMasternodeManager();

    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void Init(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs) { LOCK(cs); InitInternal(pindex); };

    std::string GetStateString() const;
    std::string GetStatus() const;

    static bool IsValidNetAddr(const CService& addrIn);

    [[nodiscard]] CBLSSignature Sign(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] std::vector<uint8_t> SignBasic(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void SetBls24OperatorKey(bls24::SecretKeyPtr sk);

    // With the operator key for quorums of a type. Not valid where the node was given none
    [[nodiscard]] llmq::QuorumSig SignForQuorum(Consensus::LLMQType type, const uint256& hash) const;
    [[nodiscard]] llmq::QuorumPubKey GetQuorumPubKey(Consensus::LLMQType type) const;
    [[nodiscard]] std::optional<llmq::QuorumSecKey> DecryptShare(const llmq::EncryptedShare& share, size_t index,
                                                                 const llmq::ShareContext& context) const;

    [[nodiscard]] COutPoint GetOutPoint() const { READ_LOCK(cs); return m_outpoint; }
    [[nodiscard]] uint256 GetProTxHash() const { READ_LOCK(cs); return m_protx_hash; }
    [[nodiscard]] CService GetService() const { READ_LOCK(cs); return m_service; }
    [[nodiscard]] CBLSPublicKey GetPubKey() const;
    [[nodiscard]] const bls24::EncodedPublicKey& GetPubKeyBls24() const { return m_operator_pk_bls24; }

private:
    [[nodiscard]] const llmq::QuorumSecKey& QuorumKey(Consensus::LLMQType type) const;
    void InitInternal(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs);
    bool GetLocalAddress(CService& addrRet) EXCLUSIVE_LOCKS_REQUIRED(cs);
};

#endif // BITCOIN_ACTIVE_MASTERNODE_H
