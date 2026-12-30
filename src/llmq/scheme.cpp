// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/scheme.h>

#include <bls/bls.h>
#include <evo/dmnstate.h>

#include <optional>
#include <utility>
#include <vector>

namespace llmq {
namespace {
//! The objects of a list, std::nullopt if any is not a valid one on BLS12-381
template <typename Value>
auto AllBls12(Span<const Value> values)
{
    std::vector<std::remove_cvref_t<decltype(values[0].Bls12())>> ret;
    ret.reserve(values.size());
    for (const Value& value : values) {
        if (!value.Bls12().IsValid()) return std::optional<decltype(ret)>{};
        ret.push_back(value.Bls12());
    }
    return std::optional{std::move(ret)};
}

class Bls12Scheme final : public KeyScheme
{
public:
    Consensus::LLMQCurve Curve() const override { return Consensus::LLMQCurve::BLS12_381; }

    const Sizes& GetSizes() const override
    {
        static constexpr Sizes sizes{
            .seckey = CBLSSecretKey::SerSize,
            .pubkey = CBLSPublicKey::SerSize,
            .sig = CBLSSignature::SerSize,
            .envelope_header = CBLSPublicKey::SerSize + uint256::size(), // the seed of the initialization vectors
        };
        return sizes;
    }

    QuorumPubKey OperatorKey(const CDeterministicMNState& state) const override { return state.pubKeyOperator.Get(); }

    QuorumSig Recover(Span<const QuorumSig> shares, Span<const uint256> pro_tx_hashes) const override
    {
        auto sigs{AllBls12(shares)};
        if (!sigs) return {};
        std::vector<CBLSId> ids(pro_tx_hashes.begin(), pro_tx_hashes.end());
        CBLSSignature ret;
        return ret.Recover(*sigs, ids) ? ret : CBLSSignature{};
    }

    QuorumSig AggregateMembersSig(Span<const QuorumSig> sigs, Span<const QuorumPubKey> keys, const uint256& hash) const override
    {
        auto bls_sigs{AllBls12(sigs)};
        auto bls_keys{AllBls12(keys)};
        if (!bls_sigs || !bls_keys) return {};
        return CBLSSignature::AggregateSecure(*bls_sigs, *bls_keys, hash);
    }

    bool VerifyMembersSig(const QuorumSig& sig, Span<const QuorumPubKey> keys, const uint256& hash,
                          BLSScheme bls12_scheme) const override
    {
        // Keys that are not valid are for the check itself to reject
        std::vector<CBLSPublicKey> bls_keys;
        bls_keys.reserve(keys.size());
        for (const auto& key : keys) {
            bls_keys.push_back(key.Bls12());
        }
        return sig.Bls12().VerifySecureAggregated(bls_keys, hash, bls12_scheme);
    }
};
} // namespace

const KeyScheme& KeyScheme::Bls12()
{
    static const Bls12Scheme scheme;
    return scheme;
}
} // namespace llmq
