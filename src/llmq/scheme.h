// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_SCHEME_H
#define BITCOIN_LLMQ_SCHEME_H

#include <bls/scheme.h>
#include <llmq/keys.h>
#include <llmq/params.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <vector>

class CDeterministicMNState;

namespace llmq {
//! How the quorums of a type sign. There is one implementation per curve
class KeyScheme
{
public:
    static const KeyScheme& Get(Consensus::LLMQCurve curve)
    {
        return curve == Consensus::LLMQCurve::BLS24_509 ? Bls24() : Bls12();
    }
    static const KeyScheme& Get(Consensus::LLMQType type) { return Get(Consensus::CurveOf(type)); }

    //! Encoded sizes
    struct Sizes {
        size_t seckey;
        size_t pubkey;
        size_t sig;
        size_t envelope_header; //!< what a member's encrypted shares start with
    };

public:
    virtual ~KeyScheme() = default;

    static constexpr std::array ALL_CURVES{Consensus::LLMQCurve::BLS12_381, Consensus::LLMQCurve::BLS24_509};

    //! The curve, for code that is about one of them only
    [[nodiscard]] virtual Consensus::LLMQCurve Curve() const = 0;
    [[nodiscard]] virtual const Sizes& GetSizes() const = 0;

    //! The key a masternode's operator registered for quorums of the scheme, not valid if there is none
    [[nodiscard]] virtual QuorumPubKey OperatorKey(const CDeterministicMNState& state) const = 0;

    //! A quorum's signature from the shares of members, given in the order of their proTxHashes
    [[nodiscard]] virtual QuorumSig Recover(Span<const QuorumSig> shares, Span<const uint256> pro_tx_hashes) const = 0;

    //! The members' signature of a commitment: one hash signed by the operator keys of the signers
    [[nodiscard]] virtual QuorumSig AggregateMembersSig(Span<const QuorumSig> sigs, Span<const QuorumPubKey> keys,
                                                        const uint256& hash) const = 0;
    [[nodiscard]] virtual bool VerifyMembersSig(const QuorumSig& sig, Span<const QuorumPubKey> keys,
                                                const uint256& hash, BLSScheme bls12_scheme) const = 0;

private:
    static const KeyScheme& Bls12();
    static const KeyScheme& Bls24();
};

//! Whether each signature is a valid one on BLS24-509. Sound for keys that are known to be owned only
[[nodiscard]] std::vector<bool> VerifyEachBls24(Span<const QuorumSig> sigs, Span<const QuorumPubKey> keys,
                                                Span<const uint256> hashes);
} // namespace llmq

#endif // BITCOIN_LLMQ_SCHEME_H
