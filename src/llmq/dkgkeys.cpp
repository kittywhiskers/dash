// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/dkgkeys.h>

#include <bls/bls_worker.h>
#include <hash.h>

#include <future>
#include <map>
#include <utility>

namespace llmq {
namespace {
class Bls12DKGKeys final : public DKGKeys
{
private:
    CBLSWorker& m_worker;
    CBLSWorkerCache m_cache;

    static std::vector<BLSVerificationVectorPtr> VvecsOf(Span<const QuorumVvec> vvecs)
    {
        std::vector<BLSVerificationVectorPtr> ret;
        ret.reserve(vvecs.size());
        for (const auto& vvec : vvecs) {
            ret.push_back(vvec.Bls12());
        }
        return ret;
    }

    static std::vector<CBLSSecretKey> SharesOf(Span<const QuorumSecKey> shares)
    {
        std::vector<CBLSSecretKey> ret;
        ret.reserve(shares.size());
        for (const auto& share : shares) {
            ret.push_back(share.Bls12());
        }
        return ret;
    }

public:
    explicit Bls12DKGKeys(CBLSWorker& worker) :
        m_worker{worker},
        m_cache{worker}
    {
    }

    QuorumSecKey MakeNewKey() const override
    {
        CBLSSecretKey key;
        key.MakeNewKey();
        return key;
    }

    bool GenerateContribution(size_t threshold, Span<const uint256> pro_tx_hashes, const uint256* seed,
                              QuorumVvec& vvec_ret, std::vector<QuorumSecKey>& shares_ret) override
    {
        std::vector<CBLSId> ids(pro_tx_hashes.begin(), pro_tx_hashes.end());
        std::vector<CBLSSecretKey> shares;
        BLSVerificationVectorPtr vvec;
        if (seed == nullptr) {
            if (!m_worker.GenerateContributions(static_cast<int>(threshold), ids, vvec, shares)) return false;
        } else {
            std::vector<CBLSSecretKey> coefficients(threshold);
            vvec = std::make_shared<std::vector<CBLSPublicKey>>();
            for (size_t i{0}; i < threshold; ++i) {
                uint256 secret{::SerializeHash(std::make_pair(*seed, static_cast<uint32_t>(i)))};
                *secret.begin() = 0; // keep it below the group order
                coefficients[i] = CBLSSecretKey{Span{secret}};
                vvec->push_back(coefficients[i].GetPublicKey());
            }
            shares.resize(ids.size());
            for (size_t i{0}; i < ids.size(); ++i) {
                if (!shares[i].SecretKeyShare(coefficients, ids[i])) return false;
            }
        }
        vvec_ret = vvec;
        shares_ret.assign(shares.begin(), shares.end());
        return true;
    }

    std::optional<EncryptedShares> Encrypt(Span<const QuorumPubKey> recipients, Span<const QuorumSecKey> shares,
                                           const ShareContext&) const override
    {
        CBLSIESMultiRecipientObjects<CBLSSecretKey> ret;
        ret.InitEncrypt(recipients.size());
        for (size_t i{0}; i < recipients.size(); ++i) {
            if (!ret.Encrypt(i, recipients[i].Bls12(), shares[i].Bls12())) return std::nullopt;
        }
        return ret;
    }

    std::vector<bool> VerifyShares(const uint256& pro_tx_hash, Span<const QuorumVvec> vvecs,
                                   Span<const QuorumSecKey> shares) override
    {
        auto bls_vvecs{VvecsOf(vvecs)};
        auto bls_shares{SharesOf(shares)};
        return m_worker.VerifyContributionShares(CBLSId{pro_tx_hash}, bls_vvecs, bls_shares, /*parallel=*/true,
                                                 /*aggregated=*/true);
    }

    std::vector<bool> VerifySharesOfVvec(Span<const uint256> pro_tx_hashes, const QuorumVvec& vvec,
                                         Span<const QuorumSecKey> shares) override
    {
        const std::vector<CBLSId> ids(pro_tx_hashes.begin(), pro_tx_hashes.end());
        const auto bls_shares{SharesOf(shares)};
        const BLSVerificationVectorPtr bls_vvec{vvec.Bls12()};
        // The tasks refer to these lists, so that every one of them has to finish before this returns
        std::vector<std::future<bool>> futures;
        futures.reserve(ids.size());
        for (size_t i{0}; i < ids.size(); ++i) {
            futures.push_back(m_worker.AsyncVerifyContributionShare(ids[i], bls_vvec, bls_shares[i]));
        }
        std::vector<bool> ret;
        ret.reserve(futures.size());
        for (auto& future : futures) {
            ret.push_back(future.get());
        }
        return ret;
    }

    QuorumVvec BuildQuorumVvec(const uint256& cache_key, Span<const QuorumVvec> vvecs) override
    {
        auto bls_vvecs{VvecsOf(vvecs)};
        return m_cache.BuildQuorumVerificationVector(cache_key, bls_vvecs);
    }

    QuorumSecKey AggregateShares(const uint256& cache_key, Span<const QuorumSecKey> shares) override
    {
        auto bls_shares{SharesOf(shares)};
        return m_cache.AggregateSecretKeys(cache_key, bls_shares);
    }

    QuorumPubKey BuildPubKeyShare(const uint256& cache_key, const QuorumVvec& vvec, const uint256& pro_tx_hash) override
    {
        return m_cache.BuildPubKeyShare(cache_key, vvec.Bls12(), CBLSId{pro_tx_hash});
    }
};
} // namespace

std::unique_ptr<DKGKeys> DKGKeys::MakeBls12(CBLSWorker& worker) { return std::make_unique<Bls12DKGKeys>(worker); }

std::optional<QuorumSecKey> EncryptedShare::Decrypt(size_t index, const QuorumSecKey& key, const ShareContext& context) const
{
    if (Curve() == Consensus::LLMQCurve::BLS24_509) return DecryptBls24(index, key, context);
    CBLSSecretKey share;
    if (!key.Bls12().IsValid() || !Bls12().Decrypt(index, key.Bls12(), share)) return std::nullopt;
    return share;
}

std::set<size_t> FindVvecsWithSharedCoefficients(Span<const QuorumVvec> vvecs)
{
    std::map<uint256, size_t> owners;
    std::set<size_t> ret;
    const auto add{[&](size_t index, const auto& keys) {
        for (const auto& key : keys) {
            const auto [it, inserted]{owners.try_emplace(key.GetHash(), index)};
            if (!inserted && it->second != index) ret.insert({it->second, index});
        }
    }};
    for (size_t i{0}; i < vvecs.size(); ++i) {
        if (vvecs[i].Bls12()) add(i, *vvecs[i].Bls12());
        if (vvecs[i].Bls24()) add(i, *vvecs[i].Bls24());
    }
    return ret;
}
} // namespace llmq
