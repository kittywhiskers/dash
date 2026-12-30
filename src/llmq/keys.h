// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_KEYS_H
#define BITCOIN_LLMQ_KEYS_H

#include <bls/bls.h>
#include <llmq/params.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace llmq {
//! An object of a quorum, on the curve of the quorum's type. Until one is assigned or read it holds none
template <typename Bls12T>
class CurveValue
{
protected:
    Bls12T m_value{};

public:
    CurveValue() = default;
    // NOLINTNEXTLINE(google-explicit-constructor)
    CurveValue(Bls12T value) :
        m_value{std::move(value)}
    {
    }

    //! The curve, for code that is about one of them only
    [[nodiscard]] Consensus::LLMQCurve Curve() const { return Consensus::LLMQCurve::BLS12_381; }

    //! The object on BLS12-381
    [[nodiscard]] const Bls12T& Bls12() const { return m_value; }
};

//! A key or signature that is decoded when it is read, so that bytes which encode none fail the read
template <typename Bls12T>
class CurvePoint : public CurveValue<Bls12T>
{
    using Base = CurveValue<Bls12T>;
    using Base::m_value;

public:
    using Base::Base;

    [[nodiscard]] bool IsValid() const { return m_value.IsValid(); }

    friend bool operator==(const CurvePoint& a, const CurvePoint& b)
    {
        if (!a.IsValid() || !b.IsValid()) return a.IsValid() == b.IsValid();
        return a.m_value == b.m_value;
    }

    //! bls12_scheme: the encoding of an object on BLS12-381, the only curve with two
    [[nodiscard]] std::string ToString(BLSScheme bls12_scheme = BLSScheme::Basic) const
    {
        return m_value.ToString(bls12_scheme);
    }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme bls12_scheme = BLSScheme::Basic) const
    {
        m_value.Serialize(s, bls12_scheme);
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme bls12_scheme = BLSScheme::Basic)
    {
        m_value.Unserialize(s, bls12_scheme);
    }
};

using QuorumPubKey = CurvePoint<CBLSPublicKey>;

class QuorumSig : public CurvePoint<CBLSSignature>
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
class QuorumLazySig : public CurveValue<CBLSLazySignature>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] QuorumSig Get() const { return m_value.Get(); }
    void Set(const QuorumSig& sig) { m_value.Set(sig.Bls12()); }

    friend bool operator==(const QuorumLazySig& a, const QuorumLazySig& b) { return a.m_value == b.m_value; }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic) const
    {
        s << Bls12();
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic)
    {
        s >> m_value;
    }
};

//! A secret key or a member's share of one
class QuorumSecKey : public CurveValue<CBLSSecretKey>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] bool IsValid() const { return m_value.IsValid(); }
    [[nodiscard]] QuorumPubKey GetPublicKey() const;
    [[nodiscard]] QuorumSig Sign(const uint256& hash) const;
    [[nodiscard]] std::string ToString() const;

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic) const
    {
        s << Bls12();
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic)
    {
        s >> m_value;
    }
};

//! The public keys to the coefficients of a member's or a quorum's polynomial. Copies share them
class QuorumVvec : public CurveValue<BLSVerificationVectorPtr>
{
public:
    using CurveValue::CurveValue;

    [[nodiscard]] explicit operator bool() const { return m_value != nullptr; }
    [[nodiscard]] size_t size() const;
    //! Whether every coefficient is a key and no two are the same
    [[nodiscard]] bool IsWellFormed() const;
    //! The constant term: of a quorum's vector the quorum's key
    [[nodiscard]] QuorumPubKey PublicKey() const;
    //! The public key to the secret key share of a member, not valid if there is none
    [[nodiscard]] QuorumPubKey KeyShare(const uint256& pro_tx_hash) const;
    [[nodiscard]] uint256 GetHash() const;
    [[nodiscard]] long UseCount() const { return m_value.use_count(); }

    template <typename Stream>
    void SerializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic) const
    {
        if (Bls12()) {
            s << *Bls12();
        } else {
            WriteCompactSize(s, 0);
        }
    }

    template <typename Stream>
    void UnserializeAs(Stream& s, Consensus::LLMQCurve, BLSScheme = BLSScheme::Basic)
    {
        // Read one by one, so that memory grows with what was received and not with the size that was announced
        m_value = std::make_shared<std::vector<CBLSPublicKey>>(ReadKeys<CBLSPublicKey>(s));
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
