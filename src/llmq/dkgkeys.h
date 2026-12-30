// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_DKGKEYS_H
#define BITCOIN_LLMQ_DKGKEYS_H

#include <bls/bls_ies.h>
#include <llmq/keys.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <memory>
#include <optional>
#include <set>
#include <vector>

class CBLSWorker;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace llmq {
//! What a member's shares are for. An envelope that authenticates it decrypts for no other quorum or sender
struct ShareContext {
    Consensus::LLMQType type;
    uint256 quorum_hash;
    uint256 sender;

    SERIALIZE_METHODS(ShareContext, obj) { READWRITE(obj.type, obj.quorum_hash, obj.sender); }
};

//! A share of a member's secret, encrypted to the operator key of the member at an index
class EncryptedShare : public CurveValue<CBLSIESEncryptedObject<CBLSSecretKey>, bls24::EncodedEnvelope>
{
public:
    using CurveValue::CurveValue;

    //! std::nullopt if it was not encrypted to the key, or for another index or context. The share can be not valid
    [[nodiscard]] std::optional<QuorumSecKey> Decrypt(size_t index, const QuorumSecKey& key,
                                                      const ShareContext& context) const;

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic) const
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            s << Bls24();
        } else {
            s << Bls12();
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic)
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            s >> m_value.emplace<1>();
        } else {
            s >> m_value.emplace<0>();
        }
    }

private:
    [[nodiscard]] std::optional<QuorumSecKey> DecryptBls24(size_t index, const QuorumSecKey& key,
                                                           const ShareContext& context) const;
};

//! The shares of a member's secret for all members of the quorum, in the order of the members
class EncryptedShares : public CurveValue<CBLSIESMultiRecipientObjects<CBLSSecretKey>, bls24::EncodedMultiEnvelope>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] size_t size() const { return Bls12().blobs.size() + Bls24().ciphertexts.size(); }
    //! The index must be less than the size
    [[nodiscard]] EncryptedShare Get(size_t index) const
    {
        if (Curve() == Consensus::LLMQCurve::BLS24_509) {
            return bls24::EncodedEnvelope{Bls24().ephemeral_pk, Bls24().ciphertexts[index]};
        }
        return CBLSIESEncryptedObject<CBLSSecretKey>{Bls12().ephemeralPubKey, Bls12().ivSeed, Bls12().blobs[index]};
    }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic) const
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            s << Bls24();
        } else {
            s << Bls12();
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic)
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            s >> m_value.emplace<1>();
        } else {
            s >> m_value.emplace<0>();
        }
    }
};

/**
 * The work on keys of a DKG and of building a quorum's keys from its result, spread over threads.
 * There is one implementation per curve. Results are kept under the cache keys the caller gives.
 */
class DKGKeys
{
public:
    //! The worker has to outlive the object
    static std::unique_ptr<DKGKeys> Make(Consensus::LLMQType type, CBLSWorker& worker)
    {
        return Consensus::CurveOf(type) == Consensus::LLMQCurve::BLS24_509 ? MakeBls24() : MakeBls12(worker);
    }
    virtual ~DKGKeys() = default;

    [[nodiscard]] virtual QuorumSecKey MakeNewKey() const = 0;

    //! A random polynomial as its vector, and the share of its secret for each member. With a seed it is not random
    virtual bool GenerateContribution(size_t threshold, Span<const uint256> pro_tx_hashes, const uint256* seed,
                                      QuorumVvec& vvec_ret, std::vector<QuorumSecKey>& shares_ret) = 0;

    //! The shares, each encrypted to the key at its place. std::nullopt if a key is not valid
    [[nodiscard]] virtual std::optional<EncryptedShares> Encrypt(Span<const QuorumPubKey> recipients,
                                                                 Span<const QuorumSecKey> shares,
                                                                 const ShareContext& context) const = 0;

    //! Whether each share is the one of the member in the vector at the same place
    virtual std::vector<bool> VerifyShares(const uint256& pro_tx_hash, Span<const QuorumVvec> vvecs,
                                           Span<const QuorumSecKey> shares) = 0;
    //! Whether each share is the one of the member at the same place in the vector
    virtual std::vector<bool> VerifySharesOfVvec(Span<const uint256> pro_tx_hashes, const QuorumVvec& vvec,
                                                 Span<const QuorumSecKey> shares) = 0;

    //! The vector of the quorum, none if the vectors have different sizes or share a coefficient
    virtual QuorumVvec BuildQuorumVvec(const uint256& cache_key, Span<const QuorumVvec> vvecs) = 0;
    virtual QuorumSecKey AggregateShares(const uint256& cache_key, Span<const QuorumSecKey> shares) = 0;
    virtual QuorumPubKey BuildPubKeyShare(const uint256& cache_key, const QuorumVvec& vvec, const uint256& pro_tx_hash) = 0;

private:
    static std::unique_ptr<DKGKeys> MakeBls12(CBLSWorker& worker);
    static std::unique_ptr<DKGKeys> MakeBls24();
};

//! Indexes of the vectors that share a coefficient with another one. Missing vectors are skipped
std::set<size_t> FindVvecsWithSharedCoefficients(Span<const QuorumVvec> vvecs);

//! Threads for the work on BLS24-509 where the chain has such quorum types. A CBLSWorker has those for BLS12-381
class Bls24WorkerThreads
{
private:
    const bool m_started;

public:
    Bls24WorkerThreads(const Consensus::Params& consensus, size_t count);
    ~Bls24WorkerThreads();
    Bls24WorkerThreads(const Bls24WorkerThreads&) = delete;
    Bls24WorkerThreads& operator=(const Bls24WorkerThreads&) = delete;
};
} // namespace llmq

#endif // BITCOIN_LLMQ_DKGKEYS_H
