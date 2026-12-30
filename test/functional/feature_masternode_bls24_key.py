#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the BLS24-509 operator key of provider transactions of version 4: how a regular, an Evo and a
shared masternode get it, that a masternode with one does not go back, and that it survives a reorg and a
reindex."""

from test_framework.messages import COIN, tx_from_hex
from test_framework.test_framework import DashTestFramework, MasternodeInfo
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    softfork_active,
)

PQAI_HEIGHT = 200
PLATFORM_NODE_ID = "8899aabbccddeeff00112233445566778899aabb"


class MasternodeBls24KeyTest(DashTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)

    def set_test_params(self):
        self.set_dash_test_params(2, 0, extra_args=[[f"-vbparams=pqai:0:999999999999:{PQAI_HEIGHT}:10:8:6:5:0"]] * 2)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self):
        """A provider transaction has no InstantSend lock, so a miner takes it after ten minutes"""
        self.bump_mocktime(10 * 60 + 1)
        self.generate(self.nodes[0], 1)

    def state(self, protx_hash, node=None):
        return (node or self.nodes[0]).protx("info", protx_hash)["state"]

    def new_masternode(self, port, evo=False):
        node = self.nodes[0]
        mn = MasternodeInfo(evo=evo, legacy=False)
        mn.generate_addresses(node)
        mn.set_params(nodePort=port)
        node.sendtoaddress(mn.fundsAddr, mn.get_collateral_value() + 1)
        self.mine()
        return mn

    def platform_args(self, mn):
        if not mn.evo:
            return {}
        return {"platform_node_id": PLATFORM_NODE_ID, "addrs_platform_p2p": [f"127.0.0.1:{mn.nodePort + 1}"],
                "addrs_platform_https": [f"127.0.0.1:{mn.nodePort + 2}"]}

    def register(self, mn):
        mn.set_params(proTxHash=mn.register_fund(self.nodes[0], True, **self.platform_args(mn)))
        self.mine()

    def update_service(self, mn, **kwargs):
        self.nodes[0].sendtoaddress(mn.fundsAddr, 1)
        self.mine()
        return mn.update_service(self.nodes[0], True, **self.platform_args(mn), **kwargs)

    def register_shared(self, port):
        node = self.nodes[0]
        funded = tx_from_hex(node.fundrawtransaction(node.createrawtransaction([], {node.getnewaddress(): 1000}), {"feeRate": 0.0001})["hex"])
        funded.vout = [out for out in funded.vout if out.nValue != 1000 * COIN]
        shares = [{"amount": 500 * COIN, "refundAddress": node.getnewaddress(), "ownerAddress": node.getnewaddress()} for _ in range(2)]
        prepared = node.protx("shared_register_prepare", funded.serialize().hex(), shares, f"127.0.0.1:{port}",
                              node.bls("generate")["public"], node.getnewaddress(), 0, 0, 0)
        combined = node.protx("shared_combine", prepared["tx"], node.protx("shared_sign", prepared["tx"])["signatures"])
        protx_hash = node.sendrawtransaction(node.signrawtransactionwithwallet(combined)["hex"])
        self.mine()
        return protx_hash

    def update_shared_registrar(self, protx_hash, operator, *key):
        node = self.nodes[0]
        fee_addr = node.getnewaddress()
        node.sendtoaddress(fee_addr, 1)
        self.mine()
        prepared = node.protx("shared_update_registrar_prepare", protx_hash, operator, "", fee_addr, *key)
        return node.protx("shared_combine", prepared["tx"], node.protx("shared_sign", prepared["tx"])["signatures"], True)

    def test_key_rpc(self):
        self.log.info("A key is made with its proof, and both can be derived again from the secret")
        node = self.nodes[0]
        key = node.bls("generate_bls24")
        assert_equal(key["operatorKeyBls24"], key["public"] + key["proof"])
        assert_equal(node.bls("generate_bls24", key["secret"]), key)
        assert_raises_rpc_error(-8, "must be a valid BLS24-509 secret key", node.bls, "generate_bls24", node.bls("generate")["secret"])

    def test_upgrade(self, mn):
        node = self.nodes[0]
        old_key = mn.keyOperator
        assert_equal(self.state(mn.proTxHash)["version"], 3)
        assert "pubKeyOperatorBls24" not in self.state(mn.proTxHash)

        self.log.info("Updates that set no key keep the version of the masternode")
        self.update_service(mn)
        self.mine()
        assert_equal(self.state(mn.proTxHash)["version"], 3)

        self.log.info("The operator raises it with the key")
        key = node.bls("generate_bls24")
        txid = self.update_service(mn, newOperatorKeyBls24=key["secret"])
        payload = node.getrawtransaction(txid, True)["proUpServTx"]
        assert_equal((payload["version"], payload["pubKeyOperatorBls24"], payload["proofOperatorBls24"]), (4, key["public"], key["proof"]))
        self.mine()
        for n in self.nodes:
            state = self.state(mn.proTxHash, n)
            assert_equal((state["version"], state["pubKeyOperatorBls24"], state["PoSeBanHeight"]), (4, key["public"], -1))
            assert_equal(state["pubKeyOperator"], mn.pubKeyOperator)

        self.log.info("Only that key signs for the operator from then on")
        self.update_service(mn, expected_assert_code=-8, expected_assert_msg="does not belong to the registered BLS24-509 public key")
        assert_raises_rpc_error(-8, "does not belong to the registered BLS24-509 public key", node.protx, "revoke", mn.proTxHash, old_key, 0)
        mn.keyOperatorBls24, mn.operatorKeyBls24 = key["secret"], key["operatorKeyBls24"]
        self.update_service(mn)
        self.mine()
        assert_equal(self.state(mn.proTxHash)["pubKeyOperatorBls24"], key["public"])

    def test_owner_updates(self, mn):
        node = self.nodes[0]
        self.log.info("The owner replaces the operator with both keys or not at all")
        new_operator, new_key = node.bls("generate"), node.bls("generate_bls24")
        node.sendtoaddress(mn.fundsAddr, 1)
        self.mine()
        mn.update_registrar(node, True, pubKeyOperator=new_operator["public"], fundsAddr=mn.fundsAddr,
                            expected_assert_code=-1, expected_assert_msg="bad-protx-bls24-key-missing")
        mismatched = new_key["public"] + node.bls("generate_bls24")["proof"]
        mn.update_registrar(node, True, pubKeyOperator=new_operator["public"], fundsAddr=mn.fundsAddr, operatorKeyBls24=mismatched,
                            expected_assert_code=-8, expected_assert_msg="does not match its proof of possession")
        mn.update_registrar(node, True, pubKeyOperator=new_operator["public"], fundsAddr=mn.fundsAddr,
                            operatorKeyBls24=new_key["operatorKeyBls24"])
        self.mine()
        state = self.state(mn.proTxHash)
        assert_equal((state["version"], state["pubKeyOperator"], state["pubKeyOperatorBls24"]), (4, new_operator["public"], new_key["public"]))
        assert_greater_than(state["PoSeBanHeight"], 0)
        mn.pubKeyOperator, mn.keyOperator = new_operator["public"], new_operator["secret"]
        mn.keyOperatorBls24, mn.operatorKeyBls24 = new_key["secret"], new_key["operatorKeyBls24"]
        self.update_service(mn)
        self.mine()
        assert_equal(self.state(mn.proTxHash)["PoSeBanHeight"], -1)

    def test_reorg_and_reindex(self, mn):
        node = self.nodes[0]
        self.log.info("A revocation takes the key and not the version, a reorg gives the key back")
        before = self.state(mn.proTxHash)
        node.sendtoaddress(mn.fundsAddr, 1)
        self.mine()
        mn.revoke(node, True, 0, fundsAddr=mn.fundsAddr)
        self.mine()
        revoked = self.state(mn.proTxHash)
        assert_equal((revoked["version"], set(revoked["pubKeyOperatorBls24"])), (4, {"0"}))
        tip = node.getbestblockhash()
        diff = node.protx("listdiff", node.getblockcount() - 1, node.getblockcount())
        changed = {protx_hash: fields for entry in diff["updatedMNs"] for protx_hash, fields in entry.items()}
        assert_equal(changed[mn.proTxHash]["pubKeyOperatorBls24"], revoked["pubKeyOperatorBls24"])
        node.invalidateblock(tip)
        assert_equal(self.state(mn.proTxHash)["pubKeyOperatorBls24"], before["pubKeyOperatorBls24"])
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(self.state(mn.proTxHash), revoked)

        self.log.info("The list is the same after a restart and a reindex")
        masternodes = node.protx("list", "registered", True)
        for args in ([], ["-reindex-chainstate"]):
            self.restart_node(1, extra_args=self.extra_args[1] + args)
            self.connect_nodes(1, 0)
            self.sync_blocks()
            strip = lambda mns: sorted(((mn["proTxHash"], mn["state"]) for mn in mns), key=lambda e: e[0])
            assert_equal(strip(self.nodes[1].protx("list", "registered", True)), strip(masternodes))

    def run_test(self):
        node = self.nodes[0]
        self.test_key_rpc()

        self.generate(node, 101 - node.getblockcount() if node.getblockcount() < 101 else 1)
        regular, evo = self.new_masternode(25001), self.new_masternode(25011, evo=True)
        self.register(regular)
        self.register(evo)
        shared = self.register_shared(25021)

        self.log.info("The key is refused before activation")
        assert not softfork_active(node, "pqai")
        self.update_service(regular, newOperatorKeyBls24=node.bls("generate_bls24")["secret"], expected_assert_code=-8,
                            expected_assert_msg="a BLS24-509 operator key requires provider transaction version 4")
        self.activate_by_name("pqai")

        self.log.info("A registration has the key")
        registered = self.new_masternode(25031)
        self.register(registered)
        assert_equal(self.state(registered.proTxHash)["pubKeyOperatorBls24"] + node.bls("generate_bls24", registered.keyOperatorBls24)["proof"],
                     registered.operatorKeyBls24)
        assert_raises_rpc_error(-8, "need the operator's BLS24-509 key", node.protx, "register_fund", node.getnewaddress(), "127.0.0.1:25041",
                                node.getnewaddress(), node.bls("generate")["public"], "", 0, node.getnewaddress(), registered.fundsAddr)

        self.test_upgrade(regular)
        self.test_upgrade(evo)
        self.test_owner_updates(regular)

        self.log.info("The participants of a shared masternode raise it together")
        key, operator = node.bls("generate_bls24"), node.bls("generate")
        self.update_shared_registrar(shared, "")
        self.mine()
        assert_equal(self.state(shared)["version"], 3)
        assert_raises_rpc_error(None, "bad-protx-version-disallowed", self.update_shared_registrar, shared, operator["public"])
        self.update_shared_registrar(shared, "", key["operatorKeyBls24"])
        self.mine()
        assert_equal((self.state(shared)["version"], self.state(shared)["pubKeyOperatorBls24"], self.state(shared)["PoSeBanHeight"]),
                     (4, key["public"], -1))
        assert_raises_rpc_error(None, "bad-protx-bls24-key-missing", self.update_shared_registrar, shared, operator["public"])
        self.update_shared_registrar(shared, "")
        self.mine()
        assert_equal(self.state(shared)["pubKeyOperatorBls24"], key["public"])
        new_key = node.bls("generate_bls24")
        self.update_shared_registrar(shared, operator["public"], new_key["operatorKeyBls24"])
        self.mine()
        assert_equal((self.state(shared)["pubKeyOperator"], self.state(shared)["pubKeyOperatorBls24"]), (operator["public"], new_key["public"]))
        assert_greater_than(self.state(shared)["PoSeBanHeight"], 0)

        self.test_reorg_and_reindex(regular)


if __name__ == '__main__':
    MasternodeBls24KeyTest().main()
