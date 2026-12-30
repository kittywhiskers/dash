// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/keys.h>

#include <hash.h>
#include <streams.h>
#include <support/cleanse.h>
#include <util/strencodings.h>

#include <dashpay/pkc/bls24/context.hpp>

#include <algorithm>
#include <ranges>
#include <set>

using dashpay::pkc::Bls24Context;
using dashpay::pkc::BlsShareId;

namespace llmq {
QuorumSig QuorumSig::FromHex(const std::string& hex, Consensus::LLMQType type)
{
    QuorumSig ret;
    if (!IsHex(hex)) return ret;
    DataStream bytes{ParseHex(hex)};
    try {
        bytes >> AsType(ret, type);
    } catch (const std::ios_base::failure&) {
        return {};
    }
    return bytes.empty() ? ret : QuorumSig{};
}

bool QuorumSig::VerifyInsecure(const QuorumPubKey& key, const uint256& hash, BLSScheme bls12_scheme) const
{
    if (Curve() == Consensus::LLMQCurve::BLS12_381) return Bls12().VerifyInsecure(key.Bls12(), hash, bls12_scheme);
    const auto* bls_sig{Bls24().Get()};
    const auto* bls_key{key.Bls24().Get()};
    return bls_sig && bls_key && Bls24Context::get().verify_digest(*bls_key, bls24::DigestOf(hash), *bls_sig).has_value();
}

void QuorumLazySig::Set(const QuorumSig& sig)
{
    if (sig.Curve() == Consensus::LLMQCurve::BLS12_381) {
        m_value.emplace<0>().Set(sig.Bls12());
    } else {
        m_value = sig.Bls24();
    }
}

QuorumPubKey QuorumSecKey::GetPublicKey() const
{
    if (Bls24()) return bls24::EncodedPublicKey{Bls24()->public_key()};
    return Bls12().IsValid() ? Bls12().GetPublicKey() : CBLSPublicKey{};
}

QuorumSig QuorumSecKey::Sign(const uint256& hash) const
{
    if (Bls24()) return bls24::EncodedSignature{Bls24()->sign_digest(bls24::DigestOf(hash))};
    return Bls12().Sign(hash);
}

std::string QuorumSecKey::ToString() const { return Bls24() ? HexStr(Bls24()->as_bytes()) : Bls12().ToString(); }

void QuorumSecKey::SetBls24Bytes(std::array<uint8_t, dashpay::pkc::kBls24SkLen>& bytes)
{
    const bool none{std::ranges::all_of(bytes, [](uint8_t c) { return c == 0; })};
    auto& key{m_value.emplace<1>(none ? nullptr : bls24::SecretKeyFromBytes(bytes))};
    memory_cleanse(bytes.data(), bytes.size());
    if (!none && !key) throw std::ios_base::failure("malformed BLS24-509 secret key");
}

size_t QuorumVvec::size() const { return Bls12() ? Bls12()->size() : Bls24() ? Bls24()->size() : 0; }

bool QuorumVvec::IsWellFormed() const
{
    std::set<uint256> hashes;
    const auto check{[&](const auto& keys) {
        return std::ranges::all_of(keys,
                                   [&](const auto& key) { return key.IsValid() && hashes.insert(key.GetHash()).second; });
    }};
    return Bls12() ? check(*Bls12()) : Bls24() && check(*Bls24());
}

void QuorumVvec::CheckBls24Keys() const
{
    if (!std::ranges::all_of(*Bls24(), [](const auto& key) { return key.IsNull() || key.IsValid(); })) {
        throw std::ios_base::failure("malformed BLS24-509 verification vector");
    }
}

QuorumPubKey QuorumVvec::PublicKey() const
{
    if (size() == 0) return {};
    if (Bls12()) return Bls12()->front();
    return Bls24()->front();
}

QuorumPubKey QuorumVvec::KeyShare(const uint256& pro_tx_hash) const
{
    if (Bls12()) {
        CBLSPublicKey key;
        return key.PublicKeyShare(*Bls12(), CBLSId{pro_tx_hash}) ? key : CBLSPublicKey{};
    }
    if (!Bls24()) return {};
    const auto keys{bls24::DecodeAll(Span{*Bls24()})};
    if (!keys) return {};
    return bls24::EncodedPublicKey{Bls24Context::get().derive_share(*keys, BlsShareId{bls24::DigestOf(pro_tx_hash)})};
}

uint256 QuorumVvec::GetHash() const
{
    HashWriter hw{};
    SerializeAs(hw, Curve());
    return hw.GetHash();
}
} // namespace llmq
