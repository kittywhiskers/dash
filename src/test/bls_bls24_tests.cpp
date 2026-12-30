// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls24.h>
#include <hash.h>
#include <span.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>

using bls24::EncodedPublicKey;
using bls24::EncodedSignature;
using dashpay::pkc::Bls24SecretKey;

namespace {
//! The public key of the secret key 1: the generator of G2 (dips#201, "Generators")
constexpr std::string_view G2_HEX{
    "886c71f1c9a51ae6aeec302981522c554f80479568fbd94cc88f13507a9dfb996eedbb728f17104aa0b8bdc129ef769a"
    "644f991180ed0ea144b6b335ea6c48a503de8a4c14160d408a6bea37ba5d3444acd95078eca5a76ca38efaf845f41385"
    "40b701bb015b5a69ce63d0c815b94d4a566e0860e776b2910be8fc05926fd0f60f97c7e528532cf37f3b8a21fdc07f53"
    "f2260d16bb6fa7aecfbce145377167600553784fe96252efecbb3720d2f07bc6f33dfd5aa25dbffd4510405463ffc9f3"
    "123cc561d1499dae80798048d9f46fdbfcbcd51c4508d60a0c46179bcbff78f80d597747c6b5b97953e9d62586992e2c"
    "2a1fc5462c47ae295c72638e85273f8f"};
//! The secret key of the seed 00 01 .. 1f (dips#201, "Key derivation")
constexpr std::string_view KEYGEN_SK_HEX{
    "00a5cf807bde80bb1cb9be7477e9693f9a9a729d541451f72abf15e18efc251cacb317b7e417ce4a4c0980293749e2f70252fff3"};

//! An encoding of the given size: a first byte of flags, zeros, and a last byte (src/bls24/vectors/encoding.json)
std::vector<uint8_t> Encoding(size_t size, uint8_t first, uint8_t last)
{
    std::vector<uint8_t> bytes(size, 0);
    bytes.front() = first;
    bytes.back() = last;
    return bytes;
}

template <typename T>
T Read(const std::vector<uint8_t>& bytes)
{
    DataStream ds{bytes};
    T ret;
    ds >> ret;
    BOOST_CHECK(ds.empty());
    return ret;
}

template <typename T>
void CheckRefused(const std::vector<std::vector<uint8_t>>& encodings)
{
    for (const auto& bytes : encodings) {
        BOOST_TEST_CONTEXT(HexStr(bytes))
        {
            const T object{Read<T>(bytes)};
            BOOST_CHECK(!object.IsValid() && object.Get() == nullptr);
            // The bytes are kept: what is written and hashed does not depend on whether they were decoded
            BOOST_CHECK(!object.IsNull());
            BOOST_CHECK_EQUAL(object.ToString(), HexStr(bytes));
            BOOST_CHECK(object.GetHash() == (HashWriter{} << Span{bytes}).GetHash());
        }
    }
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(bls_bls24_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(keys_have_the_specified_encodings)
{
    const auto one{bls24::SecretKeyFromBytes(Encoding(dashpay::pkc::kBls24SkLen, 0, 1))};
    BOOST_REQUIRE(one);
    const EncodedPublicKey g2{one->public_key()};
    BOOST_CHECK_EQUAL(g2.ToString(), G2_HEX);
    BOOST_CHECK(EncodedPublicKey::FromHex(std::string{G2_HEX}) == g2);
    BOOST_CHECK(!EncodedPublicKey::FromHex(std::string{G2_HEX.substr(2)}));
    BOOST_CHECK(!EncodedPublicKey::FromHex(std::string{G2_HEX.substr(2)} + "zz"));

    std::vector<uint8_t> seed(32);
    std::iota(seed.begin(), seed.end(), uint8_t{0});
    const auto derived{bls24::MakeSecretKeyPtr(Bls24SecretKey::from_ikm(seed))};
    BOOST_REQUIRE(derived);
    BOOST_CHECK_EQUAL(HexStr(derived->as_bytes()), KEYGEN_SK_HEX);
    const auto read{bls24::SecretKeyFromBytes(ParseHex(KEYGEN_SK_HEX))};
    BOOST_REQUIRE(read);
    BOOST_CHECK(EncodedPublicKey{read->public_key()} == EncodedPublicKey{derived->public_key()});

    BOOST_CHECK(!bls24::SecretKeyFromBytes(std::vector<uint8_t>(dashpay::pkc::kBls24SkLen, 0)));
    BOOST_CHECK(!bls24::SecretKeyFromBytes(std::vector<uint8_t>(dashpay::pkc::kBls24SkLen, 0xff)));
    BOOST_CHECK(!bls24::SecretKeyFromBytes(Encoding(dashpay::pkc::kBls24SkLen - 1, 0, 1)));
}

BOOST_AUTO_TEST_CASE(possession_is_proven_for_the_key_alone)
{
    // "prove_possession" of src/bls24/vectors/signatures.json, for the secret 2
    const auto two{bls24::SecretKeyFromBytes(Encoding(dashpay::pkc::kBls24SkLen, 0, 2))};
    BOOST_REQUIRE(two);
    const EncodedSignature proof{two->prove_possession()};
    BOOST_CHECK_EQUAL(proof.ToString(),
                      "91ec18d02fd48ee1827aaac80ce9c044d12c9093b48f952a7717afd98c5025e783380cc58c5df1e079abe5b321047900"
                      "3728ae1adcd3035f0b62c5d498764eb4");
    BOOST_REQUIRE(proof.IsValid());
    BOOST_CHECK(two->public_key()->verify_possession(*proof.Get()).has_value());

    // Neither a proof of another key nor a signature is one of this key
    const auto other{bls24::MakeSecretKeyPtr(Bls24SecretKey::generate())};
    BOOST_REQUIRE(other);
    BOOST_CHECK(!other->public_key()->verify_possession(*proof.Get()).has_value());
    const EncodedSignature signature{two->sign_digest(bls24::DigestOf(InsecureRand256()))};
    BOOST_CHECK(!two->public_key()->verify_possession(*signature.Get()).has_value());
}

BOOST_AUTO_TEST_CASE(bytes_that_encode_no_point_of_the_group_are_kept_and_not_valid)
{
    const auto key{bls24::MakeSecretKeyPtr(Bls24SecretKey::generate())};
    BOOST_REQUIRE(key);
    const EncodedPublicKey pk{key->public_key()};
    const EncodedSignature sig{key->sign_digest(bls24::DigestOf(InsecureRand256()))};
    BOOST_REQUIRE(pk.IsValid() && sig.IsValid());

    constexpr size_t PK{EncodedPublicKey::SerSize}, SIG{EncodedSignature::SerSize};
    std::vector<uint8_t> pk_uncompressed{ParseHex(pk.ToString())}, sig_uncompressed{ParseHex(sig.ToString())};
    pk_uncompressed[0] &= 0x7f;
    sig_uncompressed[0] &= 0x7f;
    std::vector<uint8_t> pk_above_modulus(PK, 0xff), sig_above_modulus(SIG, 0xff);
    pk_above_modulus[0] = sig_above_modulus[0] = 0x9f;
    // The point at infinity, and encoding/g2_decode/23 and /24: no point of the curve has the abscissa 1, and the one
    // of abscissa 2 is outside the group
    CheckRefused<EncodedPublicKey>({Encoding(PK, 0xc0, 0x00), pk_uncompressed, pk_above_modulus,
                                    Encoding(PK, 0x80, 0x01), Encoding(PK, 0xa0, 0x02)});
    // encoding/g1_decode/11, /12 and /13, a point of order two
    CheckRefused<EncodedSignature>(
        {Encoding(SIG, 0xc0, 0x00), sig_uncompressed, sig_above_modulus, Encoding(SIG, 0x80, 0x01),
         Encoding(SIG, 0xa0, 0x02),
         ParseHex("955556ffff39ca9bfcedf2b4f9c0ecf6cb8ac8495d187e8c32ea0103e01090bb626e85bf7c18a0f0"
                  "cfcb5c6071bad3d2ee63bd076e8d9300a13d118db8bfd2aa")});

    // Zeros stand for no object, as in a default one
    const EncodedPublicKey none{Read<EncodedPublicKey>(std::vector<uint8_t>(PK, 0))};
    BOOST_CHECK(none.IsNull() && !none.IsValid());
    BOOST_CHECK(none == EncodedPublicKey{} && none.GetHash() == EncodedPublicKey{}.GetHash());
    BOOST_CHECK(none != pk);
}

BOOST_AUTO_TEST_CASE(objects_survive_their_encoding)
{
    std::vector<EncodedPublicKey> keys;
    for (int i{0}; i < 3; ++i) {
        keys.emplace_back(Bls24SecretKey::generate()->public_key());
        const EncodedPublicKey read{Read<EncodedPublicKey>(ParseHex(keys.back().ToString()))};
        // Equal before and after the bytes are decoded
        BOOST_CHECK(read == keys.back());
        BOOST_CHECK(read.IsValid() && read == keys.back() && read.GetHash() == keys.back().GetHash());
    }
    BOOST_CHECK(keys[0] != keys[1]);

    const auto decoded{bls24::DecodeAll(Span<const EncodedPublicKey>{keys})};
    BOOST_REQUIRE(decoded && decoded->size() == keys.size());
    BOOST_CHECK(EncodedPublicKey{decoded->back()} == keys.back());
    keys.emplace_back();
    BOOST_CHECK(!bls24::DecodeAll(Span<const EncodedPublicKey>{keys}));
}

BOOST_AUTO_TEST_SUITE_END()
