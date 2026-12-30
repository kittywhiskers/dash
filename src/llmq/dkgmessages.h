// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_DKGMESSAGES_H
#define BITCOIN_LLMQ_DKGMESSAGES_H

#include <llmq/commitment.h>

#include <hash.h>
#include <llmq/dkgkeys.h>
#include <llmq/keys.h>
#include <llmq/params.h>
#include <serialize.h>
#include <uint256.h>
#include <util/std23.h>

#include <algorithm>
#include <memory>
#include <stddef.h>
#include <stdint.h>
#include <utility>
#include <vector>

namespace llmq {
class CDKGContribution
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    QuorumVvec vvec;
    std::shared_ptr<EncryptedShares> contributions;
    QuorumSig sig;

public:
    template <typename Stream>
    inline void SerializeWithoutSig(Stream& s) const
    {
        s << std23::to_underlying(llmqType);
        s << quorumHash;
        s << proTxHash;
        s << AsType(vvec, llmqType);
        s << AsType(*contributions, llmqType);
    }
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        SerializeWithoutSig(s);
        s << AsType(sig, llmqType);
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        s >> llmqType;
        s >> quorumHash;
        s >> proTxHash;
        auto shares{std::make_shared<EncryptedShares>()};
        s >> AsType(vvec, llmqType) >> AsType(*shares, llmqType) >> AsType(sig, llmqType);
        contributions = std::move(shares);
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        HashWriter hw{};
        SerializeWithoutSig(hw);
        hw << AsType(QuorumSig{}, llmqType);
        return hw.GetHash();
    }
};

class CDKGComplaint
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> badMembers;
    std::vector<bool> complainForMembers;
    QuorumSig sig;

public:
    CDKGComplaint() = default;
    explicit CDKGComplaint(const Consensus::LLMQParams& params) :
            badMembers(static_cast<size_t>(params.size)), complainForMembers(static_cast<size_t>(params.size)) {};

    SERIALIZE_METHODS(CDKGComplaint, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.badMembers),
                DYNBITSET(obj.complainForMembers)
                );
        // In a statement of its own, as the type has to be read before
        READWRITE(AsType(obj.sig, obj.llmqType));
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGComplaint tmp(*this);
        tmp.sig = QuorumSig();
        return ::SerializeHash(tmp);
    }
};

class CDKGJustification
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    struct Contribution {
        uint32_t index{0};
        QuorumSecKey key;
    };
    std::vector<Contribution> contributions;
    QuorumSig sig;

public:
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        s << llmqType << quorumHash << proTxHash;
        WriteCompactSize(s, contributions.size());
        for (const Contribution& contribution : contributions) {
            s << contribution.index << AsType(contribution.key, llmqType);
        }
        s << AsType(sig, llmqType);
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        s >> llmqType >> quorumHash >> proTxHash;
        contributions.clear();
        // Every entry is read from the stream, so that a count beyond what follows fails the read
        for (uint64_t i = 0, size = ReadCompactSize(s); i < size; i++) {
            Contribution& contribution{contributions.emplace_back()};
            s >> contribution.index >> AsType(contribution.key, llmqType);
        }
        s >> AsType(sig, llmqType);
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGJustification tmp(*this);
        tmp.sig = QuorumSig();
        return ::SerializeHash(tmp);
    }
};

// each member commits to a single set of valid members with this message
// then each node aggregate all received premature commitments
// into a single CFinalCommitment, which is only valid if
// enough (>=minSize) premature commitments were aggregated
class CDKGPrematureCommitment
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> validMembers;

    QuorumPubKey quorumPublicKey;
    uint256 quorumVvecHash;

    QuorumSig quorumSig; // threshold sig share of quorumHash+validMembers+pubKeyHash+vvecHash
    QuorumSig sig; // single member sig of quorumHash+validMembers+pubKeyHash+vvecHash

public:
    CDKGPrematureCommitment() = default;
    explicit CDKGPrematureCommitment(const Consensus::LLMQParams& params) :
            validMembers(static_cast<size_t>(params.size)) {};

    [[nodiscard]] int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

public:
    SERIALIZE_METHODS(CDKGPrematureCommitment, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.validMembers)
                );
        // In a statement of its own, as the type has to be read before
        READWRITE(
                AsType(obj.quorumPublicKey, obj.llmqType),
                obj.quorumVvecHash,
                AsType(obj.quorumSig, obj.llmqType),
                AsType(obj.sig, obj.llmqType)
                );
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        return BuildCommitmentHash(llmqType, quorumHash, validMembers, quorumPublicKey, quorumVvecHash);
    }
};
} // namespace llmq

#endif // BITCOIN_LLMQ_DKGMESSAGES_H
