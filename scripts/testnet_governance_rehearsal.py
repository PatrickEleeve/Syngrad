"""Signed, finalized authority checks on disposable FLChain testnets."""

import time

from flchain_fl._substrate import ExtrinsicReceipt, Keypair, SubstrateInterface

from flchain_fl.chain_client import (
    _account_identity_bytes,
    _bounded_vec,
    _find_extrinsic_index,
)

GOVERNANCE = "ComputeGovernance"
SETTLEMENT = "ComputeSettlement"
DELAY = 10
RECOVERY_THRESHOLD = 3
COUNCIL_SIZE = RECOVERY_THRESHOLD + 2  # Separate proposer and executor.
SAFETY_SIZE = 4
BALANCE = 10**15
DEPOSIT = 10**12


def identifier(number):
    return "0x" + f"{number:02x}" * 32


def new_signer():
    return Keypair.create_from_mnemonic(Keypair.generate_mnemonic())


def governed_spec(document, council, safety):
    patch = document["genesis"]["runtimeGenesis"]["patch"]
    patch["sudo"] = {"key": None}
    patch["balances"]["balances"].extend(
        [member.ss58_address, BALANCE] for member in (*council, *safety)
    )
    patch["computeGovernance"] = {
        "councilMembers": [member.ss58_address for member in council],
        "safetyMembers": [member.ss58_address for member in safety],
        "trackPolicies": [
            ["Ordinary", {"threshold": 2, "delay": DELAY, "lifetime": 120}],
            ["Emergency", {"threshold": 2, "delay": 0, "lifetime": 120}],
            [
                "Recovery",
                {"threshold": RECOVERY_THRESHOLD, "delay": 2 * DELAY, "lifetime": 120},
            ],
        ],
        "rewardsHalted": patch.get("computeGovernance", {}).get("rewardsHalted", True),
    }
    return document


class GovernanceChecks:
    def __init__(self, endpoint):
        # The host reaches the private bridge directly. Use the node's allowed
        # localhost authority since the ephemeral bridge IP is not a public RPC host.
        self.api = SubstrateInterface(
            url=endpoint,
            ws_options={
                "timeout": 35,
                "host": "localhost:9944",
                "suppress_origin": True,
            },
        )
        self.transactions = []

    def finalized(self):
        return self.api.get_chain_finalised_head()

    def read(self, pallet, storage, *keys):
        return self.api.query(
            pallet, storage, list(keys), block_hash=self.finalized()
        ).value

    def transact(self, label, signer, pallet, function, params, rejected=None):
        call = self.api.compose_call(
            call_module=pallet, call_function=function, call_params=params
        )
        tx = self.api.create_signed_extrinsic(
            call=call, keypair=signer, era={"period": 64}
        )
        included = self.api.submit_extrinsic(tx, wait_for_finalization=True)
        block = included.block_hash
        assert block, label
        # Latest substrate-interface returns raw extrinsics as byte arrays.
        # Resolve their index without invoking the incompatible block decoder.
        raw = self.api.rpc_request("chain_getBlock", [block])
        index = _find_extrinsic_index(raw, included.extrinsic_hash)
        assert index is not None, label
        receipt = ExtrinsicReceipt(
            self.api,
            extrinsic_hash=included.extrinsic_hash,
            block_hash=block,
            extrinsic_idx=index,
        )
        error = receipt.error_message
        if rejected is None:
            assert receipt.is_success, (label, error)
        else:
            assert not receipt.is_success and error["name"] == rejected, (label, error)
        block = receipt.block_hash
        assert block and self.api.get_block_number(block) <= self.height(), label
        record = {
            "check": label,
            "signer": signer.ss58_address,
            "extrinsic_hash": receipt.extrinsic_hash,
            "finalized_block": block,
            "height": self.api.get_block_number(block),
            "dispatch_error": error["name"] if error else None,
        }
        self.transactions.append(record)
        return record

    def height(self):
        return self.api.get_block_number(self.finalized())

    def wait_height(self, height):
        deadline = time.monotonic() + 100
        while self.height() < height:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"finalized chain did not reach block {height}")
            time.sleep(1)

    def sudo_pause(self, old_sudo, rejected=None):
        inner = self.api.compose_call(
            call_module="Aggregation",
            call_function="set_paused",
            call_params={"paused": True},
        )
        self.transact(
            "legacy sudo dispatch", old_sudo, "Sudo", "sudo", {"call": inner}, rejected
        )

    def baseline(self, old_sudo):
        assert self.read(GOVERNANCE, "GovernanceAuthorityActive") is False
        self.sudo_pause(old_sudo)
        assert self.read("Aggregation", "Paused") is True
        return self.transactions

    def governed(self, old_sudo, council, safety):
        assert self.read(GOVERNANCE, "GovernanceAuthorityActive") is True
        assert self.read("Sudo", "Key") is None
        assert self.read("Aggregation", "Paused") is False
        for storage, members in [
            ("CouncilMembers", council),
            ("SafetyMembers", safety),
        ]:
            roster = self.read(GOVERNANCE, storage)
            accounts = [_account_identity_bytes(account) for account in roster]
            assert accounts == [m.public_key for m in members], (storage, roster)
        self.sudo_pause(old_sudo, "CallFiltered")
        self.transact(
            "direct root call by safety member",
            safety[0],
            "Aggregation",
            "set_paused",
            {"paused": True},
            "BadOrigin",
        )

        def propose(signer, number, action, rejected=None):
            self.transact(
                f"propose {number}",
                signer,
                GOVERNANCE,
                "propose",
                {
                    "id": identifier(number),
                    "action": action,
                    "evidence": identifier(99),
                    "declared_conflicts": _bounded_vec([]),
                },
                rejected,
            )

        def approve(signer, number, rejected=None):
            return self.transact(
                f"approve {number}",
                signer,
                GOVERNANCE,
                "approve",
                {"id": identifier(number)},
                rejected,
            )

        def execute(signer, number, rejected=None):
            return self.transact(
                f"execute {number}",
                signer,
                GOVERNANCE,
                "execute",
                {"id": identifier(number)},
                rejected,
            )

        def create(number, rejected=None):
            self.transact(
                f"create compute job {number}",
                old_sudo,
                SETTLEMENT,
                "create_job",
                {
                    "job": identifier(number),
                    "spec_hash": identifier(90),
                    "budget": DEPOSIT,
                },
                rejected,
            )

        ordinary = {"NewOrderParameter": {"key": 1, "value": 1}}
        assert self.read(SETTLEMENT, "Enabled") is False
        propose(old_sudo, 1, ordinary, "NotMember")
        propose(safety[0], 1, ordinary, "NotMember")
        propose(council[0], 1, ordinary)
        approve(council[0], 1, "SeparationRequired")
        approve(safety[1], 1, "NotMember")
        approve(council[1], 1)
        approve(council[1], 1, "Duplicate")
        execute(council[3], 1, "NotApproved")
        approval = approve(council[2], 1)
        early = execute(council[3], 1, "TooEarly")
        enact = approval["height"] + DELAY
        assert early["height"] < enact
        assert self.read(SETTLEMENT, "Enabled") is False
        self.wait_height(enact)
        execute(council[2], 1, "SeparationRequired")
        assert execute(council[3], 1)["height"] >= enact
        execute(council[3], 1, "NotApproved")
        assert self.read(SETTLEMENT, "Enabled") is True
        create(11)

        incident = identifier(70)
        pause = {"EmergencyPause": {"incident": incident, "duration": 30}}
        propose(council[0], 2, pause, "NotMember")
        propose(safety[0], 2, pause)
        approve(council[1], 2, "NotMember")
        approve(safety[1], 2)
        execute(safety[3], 2, "NotApproved")
        vote = approve(safety[2], 2)
        activation = execute(safety[3], 2)
        assert activation["height"] < vote["height"] + DELAY
        assert self.read(GOVERNANCE, "NewWorkPauseUntil") == activation["height"] + 30
        create(12, "Disabled")
        self.transact(
            "refund existing escrow during pause",
            old_sudo,
            SETTLEMENT,
            "refund",
            {"job": identifier(11)},
        )
        assert self.read(SETTLEMENT, "Jobs", identifier(11))["refunded"] == DEPOSIT
        assert self.read(GOVERNANCE, "NewWorkPauseUntil") > self.height()

        resume = {"Resume": {"incident": incident}}
        propose(council[0], 3, resume, "NotMember")
        propose(safety[0], 3, resume)
        approve(safety[1], 3)
        approve(safety[2], 3)
        execute(safety[3], 3)
        assert self.read(GOVERNANCE, "NewWorkPauseUntil") == 0
        assert self.read(SETTLEMENT, "Enabled") is True
        create(12)
        self.transact(
            "refund after resume",
            old_sudo,
            SETTLEMENT,
            "refund",
            {"job": identifier(12)},
        )
        assert self.read(SETTLEMENT, "EscrowObligation") == 0
        assert self.read("Aggregation", "Paused") is False
        return self.transactions
