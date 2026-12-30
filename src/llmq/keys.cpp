// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/keys.h>

#include <hash.h>
#include <streams.h>
#include <util/strencodings.h>

#include <algorithm>
#include <ios>
#include <set>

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
    return Bls12().VerifyInsecure(key.Bls12(), hash, bls12_scheme);
}

QuorumPubKey QuorumSecKey::GetPublicKey() const { return Bls12().IsValid() ? Bls12().GetPublicKey() : CBLSPublicKey{}; }

QuorumSig QuorumSecKey::Sign(const uint256& hash) const { return Bls12().Sign(hash); }

std::string QuorumSecKey::ToString() const { return Bls12().ToString(); }

size_t QuorumVvec::size() const { return Bls12() ? Bls12()->size() : 0; }

bool QuorumVvec::IsWellFormed() const
{
    std::set<uint256> hashes;
    const auto check{[&](const auto& keys) {
        return std::ranges::all_of(keys,
                                   [&](const auto& key) { return key.IsValid() && hashes.insert(key.GetHash()).second; });
    }};
    return Bls12() && check(*Bls12());
}

QuorumPubKey QuorumVvec::PublicKey() const
{
    if (size() == 0) return {};
    return Bls12()->front();
}

QuorumPubKey QuorumVvec::KeyShare(const uint256& pro_tx_hash) const
{
    if (!Bls12()) return {};
    CBLSPublicKey key;
    return key.PublicKeyShare(*Bls12(), CBLSId{pro_tx_hash}) ? key : CBLSPublicKey{};
}

uint256 QuorumVvec::GetHash() const
{
    HashWriter hw{};
    SerializeAs(hw, Curve());
    return hw.GetHash();
}
} // namespace llmq
