// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SIGBATCH_H
#define BITCOIN_LLMQ_SIGBATCH_H

#include <bls/bls_batchverifier.h>
#include <llmq/keys.h>
#include <uint256.h>

#include <set>

namespace llmq {
//! CBLSBatchVerifier for signatures of quorums of any type
template <typename SourceId, typename MessageId>
class SigBatchVerifier
{
private:
    CBLSBatchVerifier<SourceId, MessageId> m_bls12;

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
        m_bls12.PushMessage(source, id, hash, sig.Bls12(), key.Bls12());
    }

    void Verify()
    {
        m_bls12.Verify();
        badSources.merge(m_bls12.badSources);
        badMessages.merge(m_bls12.badMessages);
    }
};
} // namespace llmq

#endif // BITCOIN_LLMQ_SIGBATCH_H
