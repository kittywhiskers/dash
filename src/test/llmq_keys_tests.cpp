// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <bls/bls24.h>
#include <bls/bls_worker.h>
#include <evo/dmnstate.h>
#include <hash.h>
#include <llmq/dkgkeys.h>
#include <llmq/keys.h>
#include <llmq/params.h>
#include <llmq/scheme.h>
#include <llmq/sigbatch.h>
#include <span.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace llmq;
using Consensus::LLMQType;

namespace {
struct KeysSetup : public BasicTestingSetup {
    //! A quorum type on each curve
    static constexpr std::array TYPES{LLMQType::LLMQ_TEST, LLMQType::LLMQ_TEST_BLS24};

    CBLSWorker worker;

    KeysSetup() { worker.Start(/*worker_count=*/2); }
    ~KeysSetup() { worker.Stop(); }

    std::unique_ptr<DKGKeys> Dkg(LLMQType type) { return DKGKeys::Make(type, worker); }
    QuorumSecKey NewKey(LLMQType type) { return Dkg(type)->MakeNewKey(); }

    static std::vector<uint256> Members(uint32_t count)
    {
        std::vector<uint256> ret;
        for (uint32_t i{0}; i < count; ++i) {
            ret.push_back((HashWriter{} << i).GetHash());
        }
        return ret;
    }
};

//! The secret key that is the number 1 or, negated, the order less one: their public keys add up to infinity
QuorumSecKey Bls24One(bool negated)
{
    const std::string one{std::string(102, '0') + "01"};
    return bls24::SecretKeyFromBytes(ParseHex(negated ? "0100000ffff870ff91ce195db5b6f3ebd1e08c94c9e193b724ed58b907ff7c"
                                                        "311a80d7cabc647746ae3ecb627c943998457fe000"
                                                      : one));
}

template <typename T>
DataStream Write(const T& obj, LLMQType type)
{
    DataStream ds{};
    ds << AsType(obj, type);
    return ds;
}

template <typename T>
T Read(DataStream ds, LLMQType type)
{
    T ret;
    ds >> AsType(ret, type);
    BOOST_CHECK(ds.empty());
    return ret;
}

bool AllOf(const std::vector<bool>& values)
{
    return std::ranges::all_of(values, [](bool value) { return value; });
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(llmq_keys_tests, KeysSetup)

BOOST_AUTO_TEST_CASE(objects_are_written_in_the_size_of_their_type)
{
    for (const auto type : TYPES) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            const auto& sizes{KeyScheme::Get(type).GetSizes()};
            const uint256 hash{InsecureRand256()};
            const QuorumSecKey key{NewKey(type)};
            const QuorumSig sig{key.Sign(hash)};

            BOOST_CHECK_EQUAL(Write(key, type).size(), sizes.seckey);
            BOOST_CHECK_EQUAL(Write(key.GetPublicKey(), type).size(), sizes.pubkey);
            BOOST_CHECK_EQUAL(Write(sig, type).size(), sizes.sig);
            BOOST_CHECK(Read<QuorumSecKey>(Write(key, type), type).GetPublicKey() == key.GetPublicKey());
            BOOST_CHECK(Read<QuorumPubKey>(Write(key.GetPublicKey(), type), type) == key.GetPublicKey());
            BOOST_CHECK(Read<QuorumSig>(Write(sig, type), type) == sig);
            BOOST_CHECK(Read<QuorumLazySig>(Write(sig, type), type).Get() == sig);
            BOOST_CHECK(QuorumSig::FromHex(sig.ToString(), type) == sig);
            BOOST_CHECK(!QuorumSig::FromHex(sig.ToString() + "00", type).IsValid());
            BOOST_CHECK(!QuorumSig::FromHex("", type).IsValid());

            // None has the size of the type it is written for
            BOOST_CHECK_EQUAL(Write(QuorumSecKey{}, type).size(), sizes.seckey);
            BOOST_CHECK_EQUAL(Write(QuorumPubKey{}, type).size(), sizes.pubkey);
            BOOST_CHECK(Read<QuorumPubKey>(Write(QuorumPubKey{}, type), type) == QuorumPubKey{});
            BOOST_CHECK(!Read<QuorumSecKey>(Write(QuorumSecKey{}, type), type).IsValid());
        }
    }

    // Bytes that are no object of BLS24-509 fail the read, but for a signature that is decoded later
    const DataStream malformed{std::vector<uint8_t>(bls24::EncodedSignature::SerSize, 0xff)};
    BOOST_CHECK_THROW(Read<QuorumSig>(malformed, LLMQType::LLMQ_TEST_BLS24), std::ios_base::failure);
    BOOST_CHECK(!Read<QuorumLazySig>(malformed, LLMQType::LLMQ_TEST_BLS24).Get().IsValid());
    const DataStream malformed_key{std::vector<uint8_t>(dashpay::pkc::kBls24SkLen, 0xff)};
    BOOST_CHECK_THROW(Read<QuorumSecKey>(malformed_key, LLMQType::LLMQ_TEST_BLS24), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(bls12_objects_are_written_as_their_own_classes_do)
{
    const auto type{LLMQType::LLMQ_TEST};
    const auto plain{[](const auto& obj) { return HexStr(DataStream{} << obj); }};
    const uint256 hash{InsecureRand256()};
    const auto dkg{Dkg(type)};
    const QuorumSecKey key{NewKey(type)};
    const QuorumPubKey pubkey{key.GetPublicKey()};
    const QuorumSig sig{key.Sign(hash)};
    BOOST_CHECK_EQUAL(HexStr(Write(key, type)), plain(key.Bls12()));
    BOOST_CHECK_EQUAL(HexStr(Write(pubkey, type)), plain(pubkey.Bls12()));
    BOOST_CHECK_EQUAL(HexStr(Write(sig, type)), plain(sig.Bls12()));
    for (const auto scheme : {BLSScheme::Legacy, BLSScheme::Basic}) { // NOLINT(bls-legacy-scheme)
        BOOST_CHECK_EQUAL(HexStr(DataStream{} << AsType(pubkey, type, scheme)), HexStr(pubkey.Bls12().ToByteVector(scheme)));
        BOOST_CHECK_EQUAL(HexStr(DataStream{} << AsType(sig, type, scheme)), HexStr(sig.Bls12().ToByteVector(scheme)));
    }

    QuorumVvec vvec;
    std::vector<QuorumSecKey> shares;
    const auto members{Members(3)};
    BOOST_REQUIRE(dkg->GenerateContribution(2, members, nullptr, vvec, shares));
    BOOST_CHECK_EQUAL(HexStr(Write(vvec, type)), plain(*vvec.Bls12()));
    BOOST_CHECK(vvec.GetHash() == ::SerializeHash(*vvec.Bls12()));
    const auto encrypted{dkg->Encrypt(std::vector{pubkey, pubkey, pubkey}, shares, {type, hash, hash})};
    BOOST_REQUIRE(encrypted);
    BOOST_CHECK_EQUAL(HexStr(Write(*encrypted, type)), plain(encrypted->Bls12()));
}

BOOST_AUTO_TEST_CASE(signatures_verify_on_their_own_curve_only)
{
    const uint256 hash{InsecureRand256()};
    for (const auto type : TYPES) {
        const auto other_type{type == TYPES[0] ? TYPES[1] : TYPES[0]};
        const QuorumSecKey key{NewKey(type)}, other{NewKey(type)}, foreign{NewKey(other_type)};
        const QuorumSig sig{key.Sign(hash)};
        BOOST_CHECK(sig.Curve() == Consensus::CurveOf(type));
        BOOST_CHECK(sig.VerifyInsecure(key.GetPublicKey(), hash));
        BOOST_CHECK(!sig.VerifyInsecure(key.GetPublicKey(), InsecureRand256()));
        BOOST_CHECK(!sig.VerifyInsecure(other.GetPublicKey(), hash));
        BOOST_CHECK(!sig.VerifyInsecure(foreign.GetPublicKey(), hash));
        BOOST_CHECK(!sig.VerifyInsecure(QuorumPubKey{}, hash));
        BOOST_CHECK(!QuorumSig{}.VerifyInsecure(key.GetPublicKey(), hash));
        BOOST_CHECK(key.GetPublicKey() != foreign.GetPublicKey());
    }
}

BOOST_AUTO_TEST_CASE(members_signature_is_of_exactly_its_signers)
{
    for (const auto type : TYPES) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            const KeyScheme& scheme{KeyScheme::Get(type)};
            const uint256 hash{InsecureRand256()};
            std::vector<QuorumSig> sigs;
            std::vector<QuorumPubKey> keys;
            for (int i{0}; i < 4; ++i) {
                const QuorumSecKey key{NewKey(type)};
                sigs.push_back(key.Sign(hash));
                keys.push_back(key.GetPublicKey());
            }
            const auto verifies = [&](const QuorumSig& sig, Span<const QuorumPubKey> signers, const uint256& signed_hash) {
                return scheme.VerifyMembersSig(sig, signers, signed_hash, BLSScheme::Basic);
            };
            const QuorumSig sig{scheme.AggregateMembersSig(sigs, keys, hash)};
            BOOST_CHECK(verifies(sig, keys, hash));
            BOOST_CHECK(!verifies(sig, keys, InsecureRand256()));
            BOOST_CHECK(!verifies(sig, Span{keys}.first(3), hash));
            BOOST_CHECK(!verifies(sig, {}, hash));
            BOOST_CHECK(!verifies(QuorumSig{}, keys, hash));
            auto one_unset{keys};
            one_unset.back() = {};
            BOOST_CHECK(!verifies(sig, one_unset, hash));
            auto one_foreign{keys};
            one_foreign.back() = NewKey(type == TYPES[0] ? TYPES[1] : TYPES[0]).GetPublicKey();
            BOOST_CHECK(!verifies(sig, one_foreign, hash));
        }
    }

    // Keys whose sum is the point at infinity verify nothing
    const std::vector<QuorumPubKey> to_infinity{Bls24One(false).GetPublicKey(), Bls24One(true).GetPublicKey()};
    BOOST_REQUIRE(to_infinity[0].IsValid() && to_infinity[1].IsValid());
    const uint256 hash{InsecureRand256()};
    BOOST_CHECK(!KeyScheme::Get(TYPES[1]).VerifyMembersSig(Bls24One(false).Sign(hash), to_infinity, hash, BLSScheme::Basic));
}

BOOST_AUTO_TEST_CASE(a_dkg_gives_shares_that_recover_the_quorum_signature)
{
    constexpr size_t THRESHOLD{3}, SIZE{5}, ME{1};
    const auto members{Members(SIZE)};
    for (const auto type : TYPES) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            const auto dkg{Dkg(type)};
            std::vector<QuorumVvec> vvecs(SIZE);
            std::vector<std::vector<QuorumSecKey>> shares(SIZE);
            for (size_t dealer{0}; dealer < SIZE; ++dealer) {
                BOOST_REQUIRE(dkg->GenerateContribution(THRESHOLD, members, nullptr, vvecs[dealer], shares[dealer]));
                BOOST_CHECK(vvecs[dealer].IsWellFormed());
                BOOST_CHECK_EQUAL(vvecs[dealer].size(), THRESHOLD);
                BOOST_CHECK(AllOf(dkg->VerifySharesOfVvec(members, vvecs[dealer], shares[dealer])));
                const auto read{Read<QuorumVvec>(Write(vvecs[dealer], type), type)};
                BOOST_CHECK(read.GetHash() == vvecs[dealer].GetHash() && read.PublicKey() == vvecs[dealer].PublicKey());
            }

            std::vector<QuorumSecKey> member_shares;
            for (size_t member{0}; member < SIZE; ++member) {
                std::vector<QuorumSecKey> received;
                for (const auto& of_dealer : shares)
                    received.push_back(of_dealer[member]);
                BOOST_CHECK(AllOf(dkg->VerifyShares(members[member], vvecs, received)));
                member_shares.push_back(dkg->AggregateShares(InsecureRand256(), received));
                if (member != ME) continue;
                received[2] = shares[2][ME + 1];
                received[3] = {};
                BOOST_CHECK((dkg->VerifyShares(members[ME], vvecs, received) ==
                             std::vector<bool>{true, true, false, false, true}));
                auto missing{vvecs};
                missing[0] = {};
                BOOST_CHECK(!dkg->VerifyShares(members[ME], missing, received)[0]);
            }
            auto swapped{shares[0]};
            std::swap(swapped[0], swapped[4]);
            BOOST_CHECK((dkg->VerifySharesOfVvec(members, vvecs[0], swapped) ==
                         std::vector<bool>{false, true, true, true, false}));

            const QuorumVvec quorum_vvec{dkg->BuildQuorumVvec(InsecureRand256(), vvecs)};
            BOOST_REQUIRE(quorum_vvec);
            const uint256 hash{InsecureRand256()};
            std::vector<QuorumSig> sig_shares;
            for (size_t member{0}; member < SIZE; ++member) {
                const QuorumPubKey key{dkg->BuildPubKeyShare(InsecureRand256(), quorum_vvec, members[member])};
                BOOST_CHECK(key == member_shares[member].GetPublicKey());
                BOOST_CHECK(key == quorum_vvec.KeyShare(members[member]));
                sig_shares.push_back(member_shares[member].Sign(hash));
                BOOST_CHECK(sig_shares.back().VerifyInsecure(key, hash));
            }

            const KeyScheme& scheme{KeyScheme::Get(type)};
            const auto recover = [&](size_t first, size_t count) {
                return scheme.Recover(Span{sig_shares}.subspan(first, count), Span{members}.subspan(first, count));
            };
            const QuorumSig recovered{recover(0, THRESHOLD)};
            BOOST_CHECK(recovered.VerifyInsecure(quorum_vvec.PublicKey(), hash));
            BOOST_CHECK(recovered == recover(2, THRESHOLD));
            BOOST_CHECK(!recover(0, THRESHOLD - 1).VerifyInsecure(quorum_vvec.PublicKey(), hash));
            const std::vector<uint256> repeated{members[0], members[0], members[1]};
            BOOST_CHECK(!scheme.Recover(Span{sig_shares}.first(THRESHOLD), repeated).IsValid());

            // Vectors of another size, with a coefficient of another vector or of the other curve make no quorum
            QuorumVvec shorter, foreign;
            std::vector<QuorumSecKey> unused;
            BOOST_REQUIRE(dkg->GenerateContribution(THRESHOLD - 1, members, nullptr, shorter, unused));
            BOOST_REQUIRE(Dkg(type == TYPES[0] ? TYPES[1] : TYPES[0])
                              ->GenerateContribution(THRESHOLD, members, nullptr, foreign, unused));
            for (const auto& wrong : {shorter, vvecs[0], foreign, QuorumVvec{}}) {
                BOOST_CHECK(!dkg->BuildQuorumVvec(InsecureRand256(), std::vector{vvecs[0], vvecs[1], wrong}));
            }
            BOOST_CHECK((FindVvecsWithSharedCoefficients(std::vector{vvecs[0], vvecs[1], QuorumVvec{}, vvecs[0]}) ==
                         std::set<size_t>{0, 3}));

            // A seed gives the same contribution every time
            const uint256 seed{InsecureRand256()};
            QuorumVvec first, second;
            BOOST_REQUIRE(dkg->GenerateContribution(THRESHOLD, members, &seed, first, unused));
            BOOST_REQUIRE(dkg->GenerateContribution(THRESHOLD, members, &seed, second, unused));
            BOOST_CHECK(first.GetHash() == second.GetHash() && first.GetHash() != vvecs[0].GetHash());
        }
    }
}

BOOST_AUTO_TEST_CASE(a_member_can_have_no_public_key_share)
{
    // The polynomial x - 1, which is zero for the member whose hash is the number 1
    const auto minus_one{Bls24One(true).GetPublicKey().Bls24()}, one{Bls24One(false).GetPublicKey().Bls24()};
    const QuorumVvec vvec{std::make_shared<const std::vector<bls24::EncodedPublicKey>>(std::vector{minus_one, one})};
    BOOST_REQUIRE(vvec.IsWellFormed());
    uint256 first{}, second{};
    first.data()[uint256::size() - 1] = 1;
    second.data()[uint256::size() - 1] = 2;
    BOOST_CHECK(!vvec.KeyShare(first).IsValid());
    BOOST_CHECK(vvec.KeyShare(second) == Bls24One(false).GetPublicKey());
    const uint256 hash{InsecureRand256()};
    BOOST_CHECK(!Bls24One(false).Sign(hash).VerifyInsecure(vvec.KeyShare(first), hash));
}

BOOST_AUTO_TEST_CASE(shares_are_encrypted_to_their_member)
{
    for (const auto type : TYPES) {
        BOOST_TEST_CONTEXT("type " << static_cast<int>(type))
        {
            const bool is_bls24{type == LLMQType::LLMQ_TEST_BLS24};
            const std::vector<QuorumSecKey> operators{NewKey(type), NewKey(type), NewKey(type)};
            const std::vector<QuorumSecKey> shares{NewKey(type), NewKey(type), NewKey(type)};
            std::vector<QuorumPubKey> recipients;
            for (const auto& key : operators)
                recipients.push_back(key.GetPublicKey());
            const ShareContext context{type, InsecureRand256(), InsecureRand256()};

            const auto encrypted{Dkg(type)->Encrypt(recipients, shares, context)};
            BOOST_REQUIRE(encrypted);
            const DataStream bytes{Write(*encrypted, type)};
            // 32 bytes in two blocks on BLS12-381, 52 bytes and a tag on BLS24-509, each after its size
            const size_t ciphertext{is_bls24 ? size_t{52 + 16} : size_t{32}};
            BOOST_CHECK_EQUAL(bytes.size(), KeyScheme::Get(type).GetSizes().envelope_header + 1 + 3 * (1 + ciphertext));
            const auto read{Read<EncryptedShares>(bytes, type)};
            BOOST_REQUIRE_EQUAL(read.size(), shares.size());

            for (size_t i{0}; i < shares.size(); ++i) {
                const auto share{Read<EncryptedShare>(Write(read.Get(i), type), type)};
                const auto decrypted{share.Decrypt(i, operators[i], context)};
                BOOST_REQUIRE(decrypted);
                BOOST_CHECK(decrypted->GetPublicKey() == shares[i].GetPublicKey());
                const auto is_share = [&](const std::optional<QuorumSecKey>& got) {
                    return got && got->GetPublicKey() == shares[i].GetPublicKey();
                };
                BOOST_CHECK(!is_share(share.Decrypt(i + 1, operators[i], context)));
                BOOST_CHECK(!is_share(share.Decrypt(i, operators[(i + 1) % 3], context)));
                BOOST_CHECK(!is_share(share.Decrypt(i, NewKey(type == TYPES[0] ? TYPES[1] : TYPES[0]), context)));
                if (!is_bls24) continue;
                // Only the envelope of BLS24-509 is bound to where it was sent
                BOOST_CHECK(!share.Decrypt(i, operators[i],
                                           {LLMQType::LLMQ_TEST_DIP0024_BLS24, context.quorum_hash, context.sender}));
                BOOST_CHECK(!share.Decrypt(i, operators[i], {type, InsecureRand256(), context.sender}));
                BOOST_CHECK(!share.Decrypt(i, operators[i], {type, context.quorum_hash, InsecureRand256()}));
                auto tampered{Write(share, type)};
                tampered[tampered.size() - 1] ^= std::byte{1};
                BOOST_CHECK(!Read<EncryptedShare>(tampered, type).Decrypt(i, operators[i], context));
            }

            auto one_unset{recipients};
            one_unset[1] = {};
            BOOST_CHECK(!Dkg(type)->Encrypt(one_unset, shares, context));
        }
    }
}

BOOST_AUTO_TEST_CASE(batches_judge_each_signature_apart)
{
    const uint256 hash{InsecureRand256()};
    const QuorumSecKey sk12{NewKey(TYPES[0])}, sk24{NewKey(TYPES[1])};
    SigBatchVerifier<int, uint256> verifier{/*per_message_fallback=*/true};
    // Source 1 has a valid signature of BLS12-381 and an invalid one of BLS24-509; source 2 a valid one of each
    verifier.PushMessage(1, uint256::ONE, hash, sk12.Sign(hash), sk12.GetPublicKey());
    verifier.PushMessage(1, uint256{2}, hash, sk24.Sign(InsecureRand256()), sk24.GetPublicKey());
    verifier.PushMessage(2, uint256{3}, hash, sk12.Sign(hash), sk12.GetPublicKey());
    verifier.PushMessage(2, uint256{4}, hash, sk24.Sign(hash), sk24.GetPublicKey());
    verifier.PushMessage(3, uint256{5}, hash, sk12.Sign(InsecureRand256()), sk12.GetPublicKey());
    verifier.Verify();
    BOOST_CHECK((verifier.badSources == std::set<int>{1, 3}));
    BOOST_CHECK((verifier.badMessages == std::set<uint256>{uint256{2}, uint256{5}}));

    // Two valid signatures that add up to infinity, with others around them
    const std::vector<QuorumSecKey> keys{Bls24One(false), Bls24One(true), sk24};
    std::vector<QuorumSig> sigs;
    std::vector<QuorumPubKey> pubkeys;
    std::vector<uint256> hashes(keys.size(), hash);
    for (const auto& key : keys) {
        sigs.push_back(key.Sign(hash));
        pubkeys.push_back(key.GetPublicKey());
    }
    BOOST_CHECK(AllOf(VerifyEachBls24(sigs, pubkeys, hashes)));
    // Two wrong ones whose errors cancel out are both found
    std::swap(sigs[0], sigs[1]);
    BOOST_CHECK((VerifyEachBls24(sigs, pubkeys, hashes) == std::vector<bool>{false, false, true}));
}

BOOST_AUTO_TEST_CASE(operator_key_is_the_one_registered_for_the_curve)
{
    const QuorumPubKey key12{NewKey(TYPES[0]).GetPublicKey()}, key24{NewKey(TYPES[1]).GetPublicKey()};
    CDeterministicMNState state;
    state.pubKeyOperator.Set(key12.Bls12());
    BOOST_CHECK(KeyScheme::Get(TYPES[0]).OperatorKey(state) == key12);
    BOOST_CHECK(!KeyScheme::Get(TYPES[1]).OperatorKey(state).IsValid());
    state.pubKeyOperatorBls24 = key24.Bls24();
    BOOST_CHECK(KeyScheme::Get(TYPES[0]).OperatorKey(state) == key12);
    BOOST_CHECK(KeyScheme::Get(TYPES[1]).OperatorKey(state) == key24);
}

BOOST_AUTO_TEST_SUITE_END()
