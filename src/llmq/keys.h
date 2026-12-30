// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_KEYS_H
#define BITCOIN_LLMQ_KEYS_H

#include <bls/bls.h>
#include <bls/bls24.h>
#include <llmq/params.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <ios>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace llmq {
/**
 * An object of a quorum, on the curve of the quorum's type. Until one is assigned or read it holds none.
 * Objects of different curves are never equal and no operation combines them.
 */
template <typename Bls12T, typename Bls24T>
class CurveValue
{
protected:
    std::variant<Bls12T, Bls24T> m_value;

public:
    CurveValue() = default;
    // NOLINTNEXTLINE(google-explicit-constructor)
    CurveValue(const Bls12T& value) :
        m_value{std::in_place_index<0>, value}
    {
    }
    // NOLINTNEXTLINE(google-explicit-constructor)
    CurveValue(Bls24T value) :
        m_value{std::in_place_index<1>, std::move(value)}
    {
    }

    //! The curve, for code that is about one of them only
    [[nodiscard]] Consensus::LLMQCurve Curve() const
    {
        return m_value.index() == 0 ? Consensus::LLMQCurve::BLS12_381 : Consensus::LLMQCurve::BLS24_509;
    }

    //! The object on BLS12-381, an empty one if it is on the other curve
    [[nodiscard]] const Bls12T& Bls12() const
    {
        static const Bls12T none{};
        const auto* value{std::get_if<0>(&m_value)};
        return value ? *value : none;
    }

    //! The object on BLS24-509, an empty one if it is on the other curve
    [[nodiscard]] const Bls24T& Bls24() const
    {
        static const Bls24T none{};
        const auto* value{std::get_if<1>(&m_value)};
        return value ? *value : none;
    }
};

//! A key or signature that is decoded when it is read, so that bytes which encode none fail the read
template <typename Bls12T, typename Bls24T>
class CurvePoint : public CurveValue<Bls12T, Bls24T>
{
    using Base = CurveValue<Bls12T, Bls24T>;
    using Base::m_value;

public:
    using Base::Base;

    [[nodiscard]] bool IsValid() const
    {
        return std::visit([](const auto& value) { return value.IsValid(); }, m_value);
    }

    friend bool operator==(const CurvePoint& a, const CurvePoint& b)
    {
        if (!a.IsValid() || !b.IsValid()) return a.IsValid() == b.IsValid();
        return a.m_value == b.m_value;
    }

    //! bls12_scheme: the encoding of an object on BLS12-381, the only curve with two
    [[nodiscard]] std::string ToString(BLSScheme bls12_scheme = BLSScheme::Basic) const
    {
        const auto* value{std::get_if<1>(&m_value)};
        return value ? value->ToString() : this->Bls12().ToString(bls12_scheme);
    }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme bls12_scheme = BLSScheme::Basic) const
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            s << this->Bls24();
        } else {
            this->Bls12().Serialize(s, bls12_scheme);
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme bls12_scheme = BLSScheme::Basic)
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            auto& value{m_value.template emplace<1>()};
            s >> value;
            if (!value.IsNull() && !value.IsValid()) throw std::ios_base::failure("malformed BLS24-509 object");
        } else {
            m_value.template emplace<0>().Unserialize(s, bls12_scheme);
        }
    }
};

using QuorumPubKey = CurvePoint<CBLSPublicKey, bls24::EncodedPublicKey>;

class QuorumSig : public CurvePoint<CBLSSignature, bls24::EncodedSignature>
{
public:
    using CurvePoint::CurvePoint;

    //! Not valid if the text is not the hex of a signature of the type
    [[nodiscard]] static QuorumSig FromHex(const std::string& hex, Consensus::LLMQType type);

    //! Sound for a key that is known to be owned only. bls12_scheme maps the hash to the curve on BLS12-381
    [[nodiscard]] bool VerifyInsecure(const QuorumPubKey& key, const uint256& hash,
                                      BLSScheme bls12_scheme = BLSScheme::Basic) const;
};

//! A signature that is decoded on first use, so that reading one off the network is cheap
class QuorumLazySig : public CurveValue<CBLSLazySignature, bls24::EncodedSignature>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] QuorumSig Get() const
    {
        if (Curve() == Consensus::LLMQCurve::BLS24_509) return Bls24();
        return Bls12().Get();
    }
    void Set(const QuorumSig& sig);

    friend bool operator==(const QuorumLazySig& a, const QuorumLazySig& b) { return a.m_value == b.m_value; }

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

//! A secret key or a member's share of one. Copies of one on BLS24-509 share the key
class QuorumSecKey : public CurveValue<CBLSSecretKey, bls24::SecretKeyPtr>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] bool IsValid() const { return Bls12().IsValid() || Bls24() != nullptr; }
    [[nodiscard]] QuorumPubKey GetPublicKey() const;
    [[nodiscard]] QuorumSig Sign(const uint256& hash) const;
    [[nodiscard]] std::string ToString() const;

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic) const
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            static constexpr std::array<uint8_t, dashpay::pkc::kBls24SkLen> none{};
            s.write(Bls24() ? MakeByteSpan(Bls24()->as_bytes()) : MakeByteSpan(none));
        } else {
            s << Bls12();
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic)
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            std::array<uint8_t, dashpay::pkc::kBls24SkLen> bytes;
            s >> bytes;
            SetBls24Bytes(bytes);
        } else {
            s >> m_value.emplace<0>();
        }
    }

private:
    //! Wipes the bytes. Fails for ones that are neither a key nor all zero
    void SetBls24Bytes(std::array<uint8_t, dashpay::pkc::kBls24SkLen>& bytes);
};

//! The public keys to the coefficients of a member's or a quorum's polynomial. Copies share them
class QuorumVvec : public CurveValue<BLSVerificationVectorPtr, std::shared_ptr<const std::vector<bls24::EncodedPublicKey>>>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] explicit operator bool() const { return Bls12() != nullptr || Bls24() != nullptr; }
    [[nodiscard]] size_t size() const;
    //! Whether every coefficient is a key and no two are the same
    [[nodiscard]] bool IsWellFormed() const;
    //! The constant term: of a quorum's vector the quorum's key
    [[nodiscard]] QuorumPubKey PublicKey() const;
    //! The public key to the secret key share of a member, not valid if there is none
    [[nodiscard]] QuorumPubKey KeyShare(const uint256& pro_tx_hash) const;
    [[nodiscard]] uint256 GetHash() const;
    [[nodiscard]] long UseCount() const { return Bls12() ? Bls12().use_count() : Bls24().use_count(); }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic) const
    {
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            if (Bls24()) {
                s << *Bls24();
            } else {
                WriteCompactSize(s, 0);
            }
        } else {
            if (Bls12()) {
                s << *Bls12();
            } else {
                WriteCompactSize(s, 0);
            }
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve curve, BLSScheme = BLSScheme::Basic)
    {
        // Read one by one, so that memory grows with what was received and not with the size that was announced
        if (curve == Consensus::LLMQCurve::BLS24_509) {
            m_value = std::make_shared<const std::vector<bls24::EncodedPublicKey>>(ReadKeys<bls24::EncodedPublicKey>(s));
            CheckBls24Keys();
        } else {
            m_value = std::make_shared<std::vector<CBLSPublicKey>>(ReadKeys<CBLSPublicKey>(s));
        }
    }

private:
    template <typename Key, typename Stream>
    static std::vector<Key> ReadKeys(Stream& s)
    {
        std::vector<Key> keys;
        for (uint64_t i{0}, count{ReadCompactSize(s)}; i < count; ++i) {
            s >> keys.emplace_back();
        }
        return keys;
    }
    void CheckBls24Keys() const;
};

//! Reads and writes an object as one of a quorum type, whose curve the bytes of the object don't say
template <typename T>
class OfType
{
private:
    T& m_obj;
    const Consensus::LLMQCurve m_curve;
    const BLSScheme m_bls12_scheme;

public:
    OfType(T& obj, Consensus::LLMQType type, BLSScheme bls12_scheme = BLSScheme::Basic) :
        m_obj{obj},
        m_curve{Consensus::CurveOf(type)},
        m_bls12_scheme{bls12_scheme}
    {
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        m_obj.SerializeAs(s, m_curve, m_bls12_scheme);
    }

    template <typename Stream>
    void Unserialize(Stream& s) const
    {
        m_obj.UnserializeAs(s, m_curve, m_bls12_scheme);
    }
};

//! OfType for SERIALIZE_METHODS, where the object is const when it is written
template <typename T>
OfType<T> AsType(const T& obj, Consensus::LLMQType type, BLSScheme bls12_scheme = BLSScheme::Basic)
{
    return {const_cast<T&>(obj), type, bls12_scheme};
}
} // namespace llmq

#endif // BITCOIN_LLMQ_KEYS_H
