// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/dkgkeys.h>

#include <bls/bls24.h>
#include <consensus/params.h>
#include <hash.h>
#include <streams.h>
#include <sync.h>

#include <dashpay/pkc/bls24/context.hpp>

#include <algorithm>
#include <array>
#include <future>
#include <map>
#include <span>
#include <utility>

using dashpay::pkc::Bls24Context;
using dashpay::pkc::Bls24EsEnvelope;
using dashpay::pkc::Bls24PublicKey;
using dashpay::pkc::Bls24SecretKey;
using dashpay::pkc::BlsError;
using dashpay::pkc::BlsResult;
using dashpay::pkc::BlsShareId;

namespace llmq {
namespace {
BlsShareId ShareIdOf(const uint256& pro_tx_hash) { return BlsShareId{bls24::DigestOf(pro_tx_hash)}; }

std::span<const uint8_t> AsStdSpan(const DataStream& s) { return {UCharCast(s.data()), s.size()}; }

class Bls24DKGKeys final : public DKGKeys
{
private:
    // The context of the library keeps sums and shares of keys itself
    Mutex m_mutex;
    std::map<uint256, QuorumVvec> m_vvecs GUARDED_BY(m_mutex);

    //! The shares of members in one vector, derived on the threads as far as they have room for the work
    static std::vector<QuorumPubKey> DeriveShares(const QuorumVvec& vvec, Span<const uint256> pro_tx_hashes)
    {
        std::vector<QuorumPubKey> ret(pro_tx_hashes.size());
        if (!vvec.Bls24()) return ret;
        const auto keys{bls24::DecodeAll(Span{*vvec.Bls24()})};
        if (!keys) return ret;
        std::vector<BlsShareId> ids;
        ids.reserve(pro_tx_hashes.size());
        for (const auto& pro_tx_hash : pro_tx_hashes) {
            ids.push_back(ShareIdOf(pro_tx_hash));
        }
        const auto shares{Bls24Context::get().worker().async_derive_shares(*keys, ids).get()};
        for (size_t i{0}; i < ret.size(); ++i) {
            auto share{shares[i]};
            if (!share && share.error() == BlsError::TooManyRequests) {
                share = Bls24Context::get().derive_share(*keys, ids[i]);
            }
            ret[i] = bls24::EncodedPublicKey{share};
        }
        return ret;
    }

    static bool IsShareOf(const QuorumSecKey& share, const QuorumPubKey& key)
    {
        return share.Bls24() && key.Bls24().Get() && share.Bls24()->verify_pubkey(*key.Bls24().Get());
    }

    static bool Generate(std::vector<Bls24SecretKey>& coefficients, size_t threshold, const uint256* seed)
    {
        for (size_t i{0}; i < threshold; ++i) {
            const uint256 ikm{seed ? ::SerializeHash(std::make_pair(*seed, static_cast<uint32_t>(i))) : uint256{}};
            auto key{seed ? Bls24SecretKey::from_ikm({ikm.begin(), ikm.size()}) : Bls24SecretKey::generate()};
            if (!key) return false;
            coefficients.push_back(std::move(*key));
        }
        return true;
    }

public:
    QuorumSecKey MakeNewKey() const override { return bls24::MakeSecretKeyPtr(Bls24SecretKey::generate()); }

    bool GenerateContribution(size_t threshold, Span<const uint256> pro_tx_hashes, const uint256* seed,
                              QuorumVvec& vvec_ret, std::vector<QuorumSecKey>& shares_ret) override
    {
        std::vector<Bls24SecretKey> coefficients;
        coefficients.reserve(threshold);
        if (!Generate(coefficients, threshold, seed)) return false;
        std::vector<bls24::EncodedPublicKey> vvec;
        vvec.reserve(threshold);
        for (const auto& coefficient : coefficients) {
            if (!vvec.emplace_back(coefficient.public_key()).IsValid()) return false;
        }
        std::vector<QuorumSecKey> shares;
        shares.reserve(pro_tx_hashes.size());
        for (const auto& pro_tx_hash : pro_tx_hashes) {
            shares.emplace_back(
                bls24::MakeSecretKeyPtr(Bls24SecretKey::derive_share(coefficients, ShareIdOf(pro_tx_hash))));
            if (!shares.back().IsValid()) return false;
        }
        vvec_ret = std::make_shared<const std::vector<bls24::EncodedPublicKey>>(std::move(vvec));
        shares_ret = std::move(shares);
        return true;
    }

    std::optional<EncryptedShares> Encrypt(Span<const QuorumPubKey> recipients, Span<const QuorumSecKey> shares,
                                           const ShareContext& context) const override
    {
        static constexpr std::array<uint8_t, dashpay::pkc::kBls24SkLen> none{};
        std::vector<Bls24PublicKey> keys;
        std::vector<std::span<const uint8_t>> plaintexts;
        keys.reserve(recipients.size());
        plaintexts.reserve(shares.size());
        for (size_t i{0}; i < recipients.size(); ++i) {
            const auto* key{recipients[i].Bls24().Get()};
            if (key == nullptr) return std::nullopt;
            keys.push_back(*key);
            plaintexts.push_back(shares[i].Bls24() ? shares[i].Bls24()->as_bytes() : std::span<const uint8_t>{none});
        }
        const DataStream aad{DataStream{} << context};
        const auto envelope{Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(keys, plaintexts, AsStdSpan(aad))};
        if (!envelope) return std::nullopt;
        return bls24::EncodedMultiEnvelope{envelope->ephemeral_pk(), envelope->ciphertexts()};
    }

    std::vector<bool> VerifyShares(const uint256& pro_tx_hash, Span<const QuorumVvec> vvecs,
                                   Span<const QuorumSecKey> shares) override
    {
        const std::array ids{ShareIdOf(pro_tx_hash)};
        std::vector<std::future<std::vector<BlsResult<Bls24PublicKey>>>> futures(vvecs.size());
        for (size_t i{0}; i < vvecs.size(); ++i) {
            if (!vvecs[i].Bls24()) continue;
            const auto keys{bls24::DecodeAll(Span{*vvecs[i].Bls24()})};
            if (keys) futures[i] = Bls24Context::get().worker().async_derive_shares(*keys, ids);
        }
        std::vector<bool> ret(vvecs.size());
        for (size_t i{0}; i < vvecs.size(); ++i) {
            if (!futures[i].valid()) continue;
            const auto derived{futures[i].get()};
            const bool refused{!derived[0] && derived[0].error() == BlsError::TooManyRequests};
            ret[i] = IsShareOf(shares[i], refused ? vvecs[i].KeyShare(pro_tx_hash) : bls24::EncodedPublicKey{derived[0]});
        }
        return ret;
    }

    std::vector<bool> VerifySharesOfVvec(Span<const uint256> pro_tx_hashes, const QuorumVvec& vvec,
                                         Span<const QuorumSecKey> shares) override
    {
        const auto keys{DeriveShares(vvec, pro_tx_hashes)};
        std::vector<bool> ret(keys.size());
        for (size_t i{0}; i < keys.size(); ++i) {
            ret[i] = IsShareOf(shares[i], keys[i]);
        }
        return ret;
    }

    QuorumVvec BuildQuorumVvec(const uint256& cache_key, Span<const QuorumVvec> vvecs) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        const auto [it, inserted]{m_vvecs.try_emplace(cache_key)};
        if (inserted) it->second = SumVvecs(vvecs);
        return it->second;
    }

    QuorumSecKey AggregateShares(const uint256&, Span<const QuorumSecKey> shares) override
    {
        std::vector<Bls24SecretKey> keys;
        keys.reserve(shares.size());
        for (const auto& share : shares) {
            if (!share.Bls24()) return {};
            auto key{share.Bls24()->clone()};
            if (!key) return {};
            keys.push_back(std::move(*key));
        }
        return bls24::MakeSecretKeyPtr(Bls24SecretKey::aggregate(keys));
    }

    QuorumPubKey BuildPubKeyShare(const uint256&, const QuorumVvec& vvec, const uint256& pro_tx_hash) override
    {
        return vvec.KeyShare(pro_tx_hash);
    }

private:
    static QuorumVvec SumVvecs(Span<const QuorumVvec> vvecs)
    {
        if (vvecs.empty() || !FindVvecsWithSharedCoefficients(vvecs).empty()) return {};
        std::vector<std::vector<Bls24PublicKey>> decoded;
        decoded.reserve(vvecs.size());
        for (const auto& vvec : vvecs) {
            auto keys{vvec.Bls24() && vvec.IsWellFormed() ? bls24::DecodeAll(Span{*vvec.Bls24()}) : std::nullopt};
            if (!keys || keys->size() != vvecs[0].size()) return {};
            decoded.push_back(std::move(*keys));
        }
        std::vector<std::vector<Bls24PublicKey>> columns(vvecs[0].size());
        std::vector<std::future<BlsResult<Bls24PublicKey>>> futures;
        futures.reserve(columns.size());
        for (size_t i{0}; i < columns.size(); ++i) {
            for (const auto& keys : decoded) {
                columns[i].push_back(keys[i]);
            }
            futures.push_back(Bls24Context::get().worker().async_aggregate(columns[i]));
        }
        std::vector<bls24::EncodedPublicKey> sums;
        sums.reserve(columns.size());
        for (size_t i{0}; i < columns.size(); ++i) {
            auto sum{futures[i].get()};
            if (!sum && sum.error() == BlsError::TooManyRequests) sum = Bls24PublicKey::aggregate(columns[i]);
            if (!sum) return {};
            sums.emplace_back(*sum);
        }
        return std::make_shared<const std::vector<bls24::EncodedPublicKey>>(std::move(sums));
    }
};
} // namespace

std::unique_ptr<DKGKeys> DKGKeys::MakeBls24() { return std::make_unique<Bls24DKGKeys>(); }

std::optional<QuorumSecKey> EncryptedShare::DecryptBls24(size_t index, const QuorumSecKey& key,
                                                         const ShareContext& context) const
{
    const auto* ephemeral_pk{Bls24().ephemeral_pk.Get()};
    if (ephemeral_pk == nullptr || !key.Bls24()) return std::nullopt;
    const auto envelope{Bls24EsEnvelope::make(*ephemeral_pk, Bls24().ciphertext)};
    if (!envelope) return std::nullopt;
    const DataStream aad{DataStream{} << context};
    const auto plaintext{key.Bls24()->decrypt_es_aes256gcm_hkdfsha256(*envelope, index, AsStdSpan(aad))};
    if (!plaintext) return std::nullopt;
    return bls24::SecretKeyFromBytes({plaintext->data(), plaintext->size()});
}

Bls24WorkerThreads::Bls24WorkerThreads(const Consensus::Params& consensus, size_t count) :
    m_started{std::ranges::any_of(consensus.llmqs, [](const auto& params) {
        return Consensus::CurveOf(params.type) == Consensus::LLMQCurve::BLS24_509;
    })}
{
    if (m_started) Bls24Context::get().worker().start(count);
}

Bls24WorkerThreads::~Bls24WorkerThreads()
{
    if (m_started) Bls24Context::get().worker().stop();
}
} // namespace llmq
