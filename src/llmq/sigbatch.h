// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGBATCH_H
#define BITCOIN_LLMQ_SIGBATCH_H

#include <bls/bls_batchverifier.h>
#include <llmq/keys.h>
#include <llmq/scheme.h>
#include <uint256.h>

#include <set>
#include <utility>
#include <vector>

namespace llmq {
//! CBLSBatchVerifier for signatures of quorums of any type
template <typename SourceId, typename MessageId>
class SigBatchVerifier
{
private:
    CBLSBatchVerifier<SourceId, MessageId> m_bls12;
    bool m_has_bls12{false};

    std::vector<std::pair<SourceId, MessageId>> m_origins;
    std::vector<QuorumSig> m_sigs;
    std::vector<QuorumPubKey> m_keys;
    std::vector<uint256> m_hashes;

public:
    std::set<SourceId> badSources;
    std::set<MessageId> badMessages; //!< on BLS12-381 only filled with per_message_fallback

    explicit SigBatchVerifier(bool per_message_fallback) :
        m_bls12{/*_secureVerification=*/false, per_message_fallback}
    {
    }

    //! The signature and the key must be valid
    void PushMessage(const SourceId& source, const MessageId& id, const uint256& hash, const QuorumSig& sig,
                     const QuorumPubKey& key)
    {
        if (sig.Curve() == Consensus::LLMQCurve::BLS12_381) {
            m_bls12.PushMessage(source, id, hash, sig.Bls12(), key.Bls12());
            m_has_bls12 = true;
            return;
        }
        m_origins.emplace_back(source, id);
        m_sigs.push_back(sig);
        m_keys.push_back(key);
        m_hashes.push_back(hash);
    }

    void Verify()
    {
        if (m_has_bls12) {
            m_bls12.Verify();
            badSources.merge(m_bls12.badSources);
            badMessages.merge(m_bls12.badMessages);
        }
        const auto valid{VerifyEachBls24(m_sigs, m_keys, m_hashes)};
        for (size_t i{0}; i < valid.size(); ++i) {
            if (valid[i]) continue;
            badSources.insert(m_origins[i].first);
            badMessages.insert(m_origins[i].second);
        }
    }
};
} // namespace llmq

#endif // BITCOIN_LLMQ_SIGBATCH_H
