// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/bls.h>
#include <test/util/masternode.h>

#include <addresstype.h>
#include <bls/bls.h>
#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <evo/dmn_types.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/sharedcollateral.h>
#include <evo/specialtx.h>
#include <evo/types.h>
#include <hash.h>
#include <key.h>
#include <messagesigner.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <span.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/std23.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

SimpleUTXOMap SelectUTXOs(const CChain& active_chain, SimpleUTXOMap& utxos, CAmount amount, CAmount& change_ret)
{
    change_ret = 0;

    SimpleUTXOMap selected_utxos;
    CAmount selected_amount{0};
    while (!utxos.empty()) {
        bool found{false};
        for (auto it = utxos.begin(); it != utxos.end(); ++it) {
            if (active_chain.Height() - it->second.nHeight < 101) {
                continue;
            }

            found = true;
            selected_amount += it->second.out.nValue;
            selected_utxos.emplace(it->first, it->second);
            utxos.erase(it);
            break;
        }
        Assert(found);
        if (selected_amount >= amount) {
            change_ret = selected_amount - amount;
            break;
        }
    }

    return selected_utxos;
}

} // namespace

SimpleUTXOMap BuildSimpleUtxoMap(const std::vector<CTransactionRef>& txs)
{
    SimpleUTXOMap utxos;
    for (auto [i, tx] : std23::views::enumerate(txs)) {
        for (auto [j, output] : std23::views::enumerate(tx->vout)) {
            if (output.scriptPubKey.IsUnspendable()) continue;
            utxos.try_emplace(COutPoint(tx->GetHash(), j), Coin(output, static_cast<int>(i) + 1, /*fCoinBaseIn=*/false));
        }
    }
    return utxos;
}

SimpleUTXOMap FundTransaction(const ChainstateManager& chainman, CMutableTransaction& tx, SimpleUTXOMap& utxos,
                              const CScript& script_payout, CAmount amount)
{
    return FundTransaction(chainman, tx, utxos, script_payout, amount, /*script_change=*/script_payout);
}

SimpleUTXOMap FundTransaction(const ChainstateManager& chainman, CMutableTransaction& tx, SimpleUTXOMap& utxos,
                              const CScript& script_payout, CAmount amount, const CScript& script_change)
{
    CAmount change;
    auto inputs = WITH_LOCK(::cs_main, return SelectUTXOs(chainman.ActiveChain(), utxos, amount, change));
    for (const auto& input : inputs) {
        tx.vin.emplace_back(input.first);
    }
    tx.vout.emplace_back(amount, script_payout);
    if (change != 0) {
        tx.vout.emplace_back(change, script_change);
    }
    return inputs;
}

void SignTransaction(CMutableTransaction& tx, const SimpleUTXOMap& coins, const CKey& coinbase_key)
{
    FillableSigningProvider keystore;
    keystore.AddKeyPubKey(coinbase_key, coinbase_key.GetPubKey());

    std::map<int, bilingual_str> input_errors;
    Assert(::SignTransaction(tx, &keystore, coins, SIGHASH_ALL, input_errors));
}

CMutableTransaction CreateProRegTx(const ChainstateManager& chainman, SimpleUTXOMap& utxos, int port,
                                   const CScript& script_payout, const CKey& coinbase_key, CKey& owner_key_ret,
                                   CBLSSecretKey& operator_key_ret)
{
    owner_key_ret.MakeNewKey(true);
    operator_key_ret.MakeNewKey();
    return CreateProRegTx(chainman, utxos, port, script_payout, coinbase_key, std::as_const(owner_key_ret),
                          std::as_const(operator_key_ret));
}

CMutableTransaction CreateProRegTx(const ChainstateManager& chainman, SimpleUTXOMap& utxos, int port,
                                   const CScript& script_payout, const CKey& coinbase_key, const CKey& owner_key,
                                   const CBLSSecretKey& operator_key, MnType type)
{
    CProRegTx pro_tx;
    pro_tx.nVersion = ProTxVersionForNextBlock(chainman);
    pro_tx.nType = type;
    if (type == MnType::Evo) {
        pro_tx.platformNodeID = uint160{Span{SerializeHash(std::make_pair(std::string{"platform"}, port)).begin(), 20}};
        pro_tx.platformP2PPort = 20000 + 2 * port;
        pro_tx.platformHTTPPort = 20001 + 2 * port;
    }
    pro_tx.netInfo = NetInfoInterface::MakeNetInfo(pro_tx.nVersion);
    pro_tx.collateralOutpoint.n = 0;
    Assert(pro_tx.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("1.1.1.1:%d", port)) == NetInfoStatus::Success);
    pro_tx.keyIDOwner = owner_key.GetPubKey().GetID();
    pro_tx.pubKeyOperator.Set(operator_key.GetPublicKey());
    pro_tx.keyIDVoting = owner_key.GetPubKey().GetID();
    pro_tx.scriptPayout = script_payout;

    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = TRANSACTION_PROVIDER_REGISTER;
    const auto spent = FundTransaction(chainman, tx, utxos, script_payout, GetMnType(type).collat_amount);
    pro_tx.inputsHash = CalcTxInputsHash(CTransaction(tx));
    SetTxPayload(tx, pro_tx);
    SignTransaction(tx, spent, coinbase_key);

    return tx;
}

CScript GenerateRandomAddress()
{
    CKey key;
    key.MakeNewKey(false);
    return GetScriptForDestination(PKHash(key.GetPubKey()));
}

ProviderTxBuilder::Operator ProviderTxBuilder::Operator::Make()
{
    Operator ret;
    ret.bls12.MakeNewKey();
    ret.bls24 = bls24::MakeSecretKeyPtr(dashpay::pkc::Bls24SecretKey::generate());
    return ret;
}

ProvenOperatorKey ProviderTxBuilder::Operator::Proven() const
{
    return {bls24->public_key(), bls24->prove_possession()};
}

static bls24::EncodedSignature SignBls24(const Bls24Secret& key, const uint256& hash)
{
    return key->sign_digest(bls24::DigestOf(hash));
}

template <typename Payload>
static uint256 SignedHash(const Payload& payload, const CTransaction&)
{
    return ::SerializeSigHash(payload);
}

//! What the owners of a shared masternode sign; an ordinary registration with its own collateral has no signature
static uint256 SignedHash(const CProRegTx& payload, const CTransaction& tx)
{
    return payload.MakeSharedRegConsentHash(tx);
}

static std::vector<CompactSignature> SignByAll(const std::vector<CKey>& owners, const uint256& hash)
{
    std::vector<CompactSignature> ret(owners.size());
    for (size_t i{0}; i < owners.size(); ++i) {
        std::vector<unsigned char> sig;
        Assert(CHashSigner::SignHash(hash, owners[i], sig));
        Assert(sig.size() == ret[i].size());
        std::copy(sig.begin(), sig.end(), ret[i].begin());
    }
    return ret;
}

template <typename Payload, typename Sign>
CMutableTransaction ProviderTxBuilder::Build(Payload payload, const Sign& sign, CAmount amount, const CScript& script)
{
    CMutableTransaction tx;
    tx.nVersion = 3;
    tx.nType = Payload::SPECIALTX_TYPE;
    const auto spent = FundTransaction(m_builder_chainman, tx, m_builder_utxos, script, amount,
                                       /*script_change=*/GetScriptForDestination(PKHash(m_builder_key.GetPubKey())));
    tx.vout.back().nValue -= fee;
    payload.inputsHash = CalcTxInputsHash(CTransaction(tx));
    sign(payload, SignedHash(payload, CTransaction(tx)));
    SetTxPayload(tx, payload);
    SignTransaction(tx, spent, m_builder_key);
    return tx;
}

template <typename Payload>
static void SetSinglePayout(Payload& payload)
{
    if (payload.nVersion >= ProTxVersion::ExtAddr) {
        payload.payouts = {{GenerateRandomAddress(), MasternodePayoutShare::MAX_REWARD}};
    } else {
        payload.scriptPayout = GenerateRandomAddress();
    }
}

CMutableTransaction ProviderTxBuilder::Register(uint16_t version, int port, const CKey& owner, const Operator& op,
                                                const std::optional<ProvenOperatorKey>& key, MnType type)
{
    CProRegTx payload;
    payload.nVersion = version;
    payload.nType = type;
    payload.netInfo = NetInfoInterface::MakeNetInfo(version);
    Assert(payload.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("1.1.1.1:%d", port)) == NetInfoStatus::Success);
    if (type == MnType::Evo) {
        payload.platformNodeID = uint160{Span{SerializeHash(std::make_pair(std::string{"platform"}, port)).begin(), 20}};
        if (version >= ProTxVersion::ExtAddr) {
            Assert(payload.netInfo->AddEntry(NetInfoPurpose::PLATFORM_P2P, strprintf("1.1.1.1:%d", port + 10000)) == NetInfoStatus::Success);
            Assert(payload.netInfo->AddEntry(NetInfoPurpose::PLATFORM_HTTPS, strprintf("1.1.1.1:%d", port + 20000)) == NetInfoStatus::Success);
        } else {
            payload.platformP2PPort = port + 10000;
            payload.platformHTTPPort = port + 20000;
        }
    }
    payload.collateralOutpoint.n = 0;
    payload.keyIDOwner = payload.keyIDVoting = owner.GetPubKey().GetID();
    payload.pubKeyOperator.Set(op.bls12.GetPublicKey());
    if (key) payload.operatorKeyBls24 = *key;
    SetSinglePayout(payload);
    return Build(payload, [](auto&, const auto&) {}, GetMnType(type).collat_amount);
}

CMutableTransaction ProviderTxBuilder::UpdateService(const uint256& hash, uint16_t version, int port,
                                                     const CBLSSecretKey& bls12, const Bls24Secret& bls24,
                                                     const std::optional<ProvenOperatorKey>& key)
{
    CProUpServTx payload;
    payload.nVersion = version;
    payload.proTxHash = hash;
    payload.netInfo = NetInfoInterface::MakeNetInfo(version);
    Assert(payload.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("1.1.1.1:%d", port)) == NetInfoStatus::Success);
    payload.operatorKeyBls24 = key;
    return Build(payload, [&](CProUpServTx& p, const uint256& sig_hash) {
        if (version < ProTxVersion::BLS24 || key) p.sig = SignBLS(bls12, sig_hash, SchemeForNextBlock(m_builder_chainman));
        if (version >= ProTxVersion::BLS24) p.sigBls24 = SignBls24(bls24, sig_hash);
    });
}

CMutableTransaction ProviderTxBuilder::UpdateRegistrar(const Node& node, uint16_t version, const CBLSSecretKey& bls12,
                                                       const std::optional<ProvenOperatorKey>& key)
{
    CProUpRegTx payload;
    payload.nVersion = version;
    payload.proTxHash = node.hash;
    payload.pubKeyOperator.Set(bls12.GetPublicKey());
    payload.operatorKeyBls24 = key;
    payload.keyIDVoting = node.owner.GetPubKey().GetID();
    SetSinglePayout(payload);
    return Build(payload, [&](CProUpRegTx& p, const uint256& sig_hash) {
        Assert(CHashSigner::SignHash(sig_hash, node.owner, p.vchSig));
    });
}

CMutableTransaction ProviderTxBuilder::RegisterShared(uint16_t version, int port, const std::vector<CKey>& owners,
                                                      const Operator& op, const std::optional<ProvenOperatorKey>& key)
{
    CProRegTx payload;
    payload.nVersion = version;
    payload.netInfo = NetInfoInterface::MakeNetInfo(version);
    Assert(payload.netInfo->AddEntry(NetInfoPurpose::CORE_P2P, strprintf("1.1.1.1:%d", port)) == NetInfoStatus::Success);
    payload.collateralOutpoint.n = 0;
    payload.keyIDVoting = owners.front().GetPubKey().GetID();
    payload.pubKeyOperator.Set(op.bls12.GetPublicKey());
    if (key) payload.operatorKeyBls24 = *key;
    const CAmount collateral{GetMnType(payload.nType).collat_amount};
    for (const auto& owner : owners) {
        payload.shares.push_back({collateral / static_cast<CAmount>(owners.size()), GenerateRandomAddress(), CScript(),
                                  owner.GetPubKey().GetID()});
    }
    return Build(payload, [&](CProRegTx& p, const uint256& hash) { p.vchJoinSigs = SignByAll(owners, hash); },
                 collateral, SharedCollateralScript());
}

CMutableTransaction ProviderTxBuilder::UpdateSharedRegistrar(const SharedNode& node, uint16_t version,
                                                             const CBLSSecretKey& bls12,
                                                             const std::optional<ProvenOperatorKey>& key)
{
    CProUpSharedRegTx payload;
    payload.nVersion = version;
    payload.proTxHash = node.hash;
    payload.pubKeyOperator.Set(bls12.GetPublicKey());
    payload.operatorKeyBls24 = key;
    payload.keyIDVoting = node.owners.front().GetPubKey().GetID();
    return Build(payload, [&](CProUpSharedRegTx& p, const uint256& hash) { p.vchSigs = SignByAll(node.owners, hash); });
}

CMutableTransaction ProviderTxBuilder::Revoke(const uint256& hash, uint16_t version, const CBLSSecretKey& key)
{
    CProUpRevTx payload;
    payload.nVersion = version;
    payload.proTxHash = hash;
    return Build(payload, [&](CProUpRevTx& p, const uint256& sig_hash) { p.sig = key.Sign(sig_hash); });
}

CMutableTransaction ProviderTxBuilder::Revoke(const uint256& hash, uint16_t version, const Bls24Secret& key)
{
    CProUpRevTx payload;
    payload.nVersion = version;
    payload.proTxHash = hash;
    return Build(payload, [&](CProUpRevTx& p, const uint256& sig_hash) { p.sigBls24 = SignBls24(key, sig_hash); });
}
