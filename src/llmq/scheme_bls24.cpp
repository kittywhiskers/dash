// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/scheme.h>

#include <bls/bls24.h>
#include <evo/dmnstate.h>

#include <dashpay/pkc/bls24/context.hpp>

#include <optional>
#include <utility>
#include <vector>

using dashpay::pkc::Bls24Context;
using dashpay::pkc::Bls24PublicKey;
using dashpay::pkc::Bls24Signature;
using dashpay::pkc::Bls24SigShare;
using dashpay::pkc::BlsShareId;

namespace llmq {
namespace {
//! The objects of a list, std::nullopt if any is not a valid one on BLS24-509
template <typename Value>
auto AllBls24(Span<const Value> values)
{
    std::vector<std::remove_cvref_t<decltype(*values[0].Bls24().Get())>> ret;
    ret.reserve(values.size());
    for (const Value& value : values) {
        const auto* object{value.Bls24().Get()};
        if (object == nullptr) return std::optional<decltype(ret)>{};
        ret.push_back(*object);
    }
    return std::optional{std::move(ret)};
}

class Bls24Scheme final : public KeyScheme
{
public:
    Consensus::LLMQCurve Curve() const override { return Consensus::LLMQCurve::BLS24_509; }

    const Sizes& GetSizes() const override
    {
        static constexpr Sizes sizes{
            .seckey = dashpay::pkc::kBls24SkLen,
            .pubkey = dashpay::pkc::kBls24PkLen,
            .sig = dashpay::pkc::kBls24SigLen,
            .envelope_header = dashpay::pkc::kBls24PkLen,
        };
        return sizes;
    }

    QuorumPubKey OperatorKey(const CDeterministicMNState& state) const override { return state.pubKeyOperatorBls24; }

    QuorumSig Recover(Span<const QuorumSig> shares, Span<const uint256> pro_tx_hashes) const override
    {
        const auto sigs{AllBls24(shares)};
        if (!sigs || sigs->size() != pro_tx_hashes.size()) return {};
        std::vector<Bls24SigShare> sig_shares;
        sig_shares.reserve(sigs->size());
        for (size_t i{0}; i < sigs->size(); ++i) {
            sig_shares.emplace_back(BlsShareId{bls24::DigestOf(pro_tx_hashes[i])}, (*sigs)[i]);
        }
        return bls24::EncodedSignature{Bls24Signature::recover_shares(sig_shares)};
    }

    // The plain sum: every operator key entered the masternode list with a proof of possession
    QuorumSig AggregateMembersSig(Span<const QuorumSig> sigs, Span<const QuorumPubKey>, const uint256&) const override
    {
        const auto bls_sigs{AllBls24(sigs)};
        if (!bls_sigs) return {};
        return bls24::EncodedSignature{Bls24Signature::aggregate(*bls_sigs)};
    }

    bool VerifyMembersSig(const QuorumSig& sig, Span<const QuorumPubKey> keys, const uint256& hash, BLSScheme) const override
    {
        const auto* bls_sig{sig.Bls24().Get()};
        const auto bls_keys{AllBls24(keys)};
        if (bls_sig == nullptr || !bls_keys || bls_keys->empty()) return false;
        return Bls24Context::get().fast_verify_aggregates_digest(*bls_sig, bls24::DigestOf(hash), *bls_keys).has_value();
    }
};
} // namespace

const KeyScheme& KeyScheme::Bls24()
{
    static const Bls24Scheme scheme;
    return scheme;
}

std::vector<bool> VerifyEachBls24(Span<const QuorumSig> sigs, Span<const QuorumPubKey> keys, Span<const uint256> hashes)
{
    std::vector<bool> valid(sigs.size());
    std::vector<size_t> indexes;
    std::vector<Bls24Signature> bls_sigs;
    std::vector<Bls24PublicKey> bls_keys;
    std::vector<bls24::Digest> digests;
    for (size_t i{0}; i < sigs.size(); ++i) {
        const auto* sig{sigs[i].Bls24().Get()};
        const auto* key{keys[i].Bls24().Get()};
        if (sig == nullptr || key == nullptr) continue;
        indexes.push_back(i);
        bls_sigs.push_back(*sig);
        bls_keys.push_back(*key);
        digests.push_back(bls24::DigestOf(hashes[i]));
    }
    if (indexes.empty()) return valid;
    const auto results{Bls24Context::get().verify_batch_digests(bls_keys, digests, bls_sigs)};
    if (!results) return valid;
    for (size_t i{0}; i < indexes.size(); ++i) {
        valid[indexes[i]] = (*results)[i].has_value();
    }
    return valid;
}
} // namespace llmq
