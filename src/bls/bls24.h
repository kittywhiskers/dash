// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DASH_CRYPTO_BLS24_H
#define DASH_CRYPTO_BLS24_H

#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <dashpay/pkc/bls24.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

//! Serialization of the BLS24-509 types of dash-pkc, which does everything else on that curve
namespace bls24 {
using Digest = std::array<uint8_t, dashpay::pkc::kBls24DigestLen>;
//! Secret keys can't be copied, copies of the pointer share one
using SecretKeyPtr = std::shared_ptr<const dashpay::pkc::Bls24SecretKey>;

inline Digest DigestOf(const uint256& hash)
{
    Digest digest;
    std::copy(hash.begin(), hash.end(), digest.begin());
    return digest;
}

inline SecretKeyPtr MakeSecretKeyPtr(dashpay::pkc::BlsResult<dashpay::pkc::Bls24SecretKey>&& key)
{
    return key ? std::make_shared<const dashpay::pkc::Bls24SecretKey>(std::move(*key)) : nullptr;
}

//! The secret key with this encoding, nullptr if there is none
inline SecretKeyPtr SecretKeyFromBytes(Span<const uint8_t> bytes)
{
    using dashpay::pkc::kBls24SkLen;
    if (bytes.size() != kBls24SkLen) return nullptr;
    return MakeSecretKeyPtr(
        dashpay::pkc::Bls24SecretKey::from_bytes(std::span<const uint8_t, kBls24SkLen>{bytes.data(), kBls24SkLen}));
}

/**
 * A public key or signature as the bytes it is encoded to, decoded on first use. Every object has one encoding and
 * all zero bytes stand for none. Copies share the bytes and the decoded object.
 */
template <typename T, size_t SIZE>
class Encoded
{
private:
    struct State {
        std::array<uint8_t, SIZE> bytes{};
        mutable std::once_flag decoded;
        mutable std::optional<T> object;
    };
    std::shared_ptr<const State> m_state;

    void Set(const std::array<uint8_t, SIZE>& bytes)
    {
        m_state.reset();
        if (std::ranges::all_of(bytes, [](uint8_t c) { return c == 0; })) return;
        auto state{std::make_shared<State>()};
        state->bytes = bytes;
        m_state = std::move(state);
    }

public:
    static constexpr size_t SerSize{SIZE};

    Encoded() = default;
    // NOLINTNEXTLINE(google-explicit-constructor)
    Encoded(const T& object)
    {
        auto state{std::make_shared<State>()};
        state->bytes = object.to_bytes();
        std::call_once(state->decoded, [&] { state->object = object; });
        m_state = std::move(state);
    }
    // NOLINTNEXTLINE(google-explicit-constructor)
    Encoded(const dashpay::pkc::BlsResult<T>& result)
    {
        if (result) *this = Encoded{*result};
    }

    //! Reads hex of the right length, whether or not it is the encoding of an object
    static std::optional<Encoded> FromHex(const std::string& hex)
    {
        const auto bytes{TryParseHex<uint8_t>(hex)};
        if (!bytes || bytes->size() != SIZE) return std::nullopt;
        std::array<uint8_t, SIZE> array;
        std::ranges::copy(*bytes, array.begin());
        Encoded ret;
        ret.Set(array);
        return ret;
    }

    bool IsNull() const { return m_state == nullptr; }
    bool IsValid() const { return Get() != nullptr; }

    //! The object, nullptr if the bytes encode none
    const T* Get() const
    {
        if (!m_state) return nullptr;
        std::call_once(m_state->decoded, [this] {
            if (const auto object{T::from_bytes(m_state->bytes)}) m_state->object = *object;
        });
        return m_state->object ? &*m_state->object : nullptr;
    }

    std::array<uint8_t, SIZE> ToBytes() const { return m_state ? m_state->bytes : std::array<uint8_t, SIZE>{}; }
    std::string ToString() const { return HexStr(ToBytes()); }
    uint256 GetHash() const { return ::SerializeHash(*this); }

    friend bool operator==(const Encoded& a, const Encoded& b)
    {
        return a.m_state == b.m_state || (a.m_state && b.m_state && a.m_state->bytes == b.m_state->bytes);
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << ToBytes();
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        std::array<uint8_t, SIZE> bytes;
        s >> bytes;
        Set(bytes);
    }
};

using EncodedPublicKey = Encoded<dashpay::pkc::Bls24PublicKey, dashpay::pkc::kBls24PkLen>;
using EncodedSignature = Encoded<dashpay::pkc::Bls24Signature, dashpay::pkc::kBls24SigLen>;

//! The objects of a list, std::nullopt if one of its members encodes none
template <typename T, size_t SIZE>
std::optional<std::vector<T>> DecodeAll(Span<const Encoded<T, SIZE>> encoded)
{
    std::vector<T> objects;
    objects.reserve(encoded.size());
    for (const auto& item : encoded) {
        const T* object{item.Get()};
        if (object == nullptr) return std::nullopt;
        objects.push_back(*object);
    }
    return objects;
}

//! The fields of a Bls24EsEnvelope
struct EncodedEnvelope {
    EncodedPublicKey ephemeral_pk;
    std::vector<uint8_t> ciphertext;

    SERIALIZE_METHODS(EncodedEnvelope, obj) { READWRITE(obj.ephemeral_pk, obj.ciphertext); }
};

//! The fields of a Bls24EsMultiEnvelope
struct EncodedMultiEnvelope {
    EncodedPublicKey ephemeral_pk;
    std::vector<std::vector<uint8_t>> ciphertexts;

    SERIALIZE_METHODS(EncodedMultiEnvelope, obj) { READWRITE(obj.ephemeral_pk, obj.ciphertexts); }
};
} // namespace bls24

#endif // DASH_CRYPTO_BLS24_H
