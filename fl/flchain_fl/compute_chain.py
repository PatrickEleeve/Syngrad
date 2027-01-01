"""Direct ComputeSettlement calls and explicitly finalized observations.

The supplied substrate RPC transport and signer are trusted ports. Submission
returns a transaction hash, never proof of inclusion or finality. Reads pin all
storage queries to one GRANDPA-finalized block. No coordinator is required.
"""
from collections import OrderedDict
from dataclasses import dataclass
import threading
from .compute_protocol import ComputeReceipt, fixed_bytes, uint


def hex32(value):
    if isinstance(value,list) and all(type(x) is int and 0<=x<=255 for x in value):
        value=bytes(value)
    return "0x" + fixed_bytes(value, 32, "hash").hex()


def _account_bytes_or_none(value):
    from .compute_protocol import account_id_bytes
    if isinstance(value, list) and len(value) == 32 and all(type(x) is int and 0 <= x <= 255 for x in value):
        value = bytes(value)
    try:
        return account_id_bytes(value)
    except Exception:
        return None


def _same_account(first, second):
    a = _account_bytes_or_none(first)
    b = _account_bytes_or_none(second)
    if a is not None or b is not None:
        return a is not None and b is not None and a == b
    return first == second


@dataclass(frozen=True)
class Submission:
    transaction_hash: str
    finalized: bool = False

    def to_dict(self):
        return {"transaction_hash": self.transaction_hash, "finalized": self.finalized}


class ComputeSettlementClient:
    def __init__(self, substrate, signer):
        self.substrate = substrate
        self.signer = signer

    def _submit(self, call, **params):
        composed = self.substrate.compose_call(call_module="ComputeSettlement", call_function=call, call_params=params)
        extrinsic = self.substrate.create_signed_extrinsic(call=composed, keypair=self.signer)
        # Do not retry ambiguous transport failures: reconcile finalized state
        # first. Chain receipt replay itself is idempotent.
        result = self.substrate.submit_extrinsic(extrinsic, wait_for_inclusion=False, wait_for_finalization=False)
        return Submission(str(result.extrinsic_hash))

    def is_customer(self, ledger):
        try:
            customer = ledger['customer']
            return _same_account(customer, bytes(self.signer.public_key))
        except (ValueError,TypeError,KeyError):
            return False

    def create_job(self, job, spec_hash, budget_raw):
        return self._submit("create_job", job=hex32(job), spec_hash=hex32(spec_hash), budget=uint(budget_raw,128,"budget_raw"))

    def approve_role_contract(self,job,unit,role,quote_hash,liability):
        """The client's own role account consents via its signed extrinsic.

        liability is the Unit verifier/arbitrator snapshot, not provider price
        or provider terms.liability. No third-party signer/Sudo override exists.
        """
        if type(role) is not int or role not in (2,3):raise ValueError('role must be verifier2 or arbitrator3')
        return self._submit('approve_role_contract',job=hex32(job),unit=hex32(unit),role=role,quote_hash=hex32(quote_hash),liability=uint(liability,128,'liability'))

    def withdraw_role_contract(self,job,unit,role,quote_hash,liability):
        if type(role) is not int or role not in (2,3):raise ValueError('role must be verifier2 or arbitrator3')
        return self._submit('withdraw_role_contract',job=hex32(job),unit=hex32(unit),role=role,quote_hash=hex32(quote_hash),liability=uint(liability,128,'liability'))

    def register_role(self, role):
        if type(role) is not int or role not in (2,3):
            raise ValueError("role must be verifier2 or arbitrator3")
        return self._submit("register_role",role=role)

    def prove_equivocation(self, first, first_signature, second, second_signature):
        if not isinstance(first,ComputeReceipt) or not isinstance(second,ComputeReceipt):
            raise ValueError("typed receipts required")
        return self._submit("prove_equivocation",first=first.to_dict(),first_signature="0x"+fixed_bytes(first_signature,64,"signature").hex(),second=second.to_dict(),second_signature="0x"+fixed_bytes(second_signature,64,"signature").hex())

    def reserve(self, job, unit, terms):
        if not isinstance(terms, dict):
            raise ValueError("terms must be a contract mapping")
        return self._submit("reserve", job=hex32(job), unit=hex32(unit), terms=terms)

    def accept(self, job, unit):
        return self._submit("accept", job=hex32(job), unit=hex32(unit))

    def submit_receipt(self, receipt, signature):
        if not isinstance(receipt, ComputeReceipt):
            raise ValueError("typed receipt required")
        if receipt.usage_counter != 0:
            raise ValueError("fixed-price v1 requires usage_counter=0")
        return self._submit("submit_receipt", receipt=receipt.to_dict(), signature="0x" + fixed_bytes(signature,64,"signature").hex())

    def verify(self, job, unit, outcome, evidence):
        if outcome not in ("Pass", "Fail", "Inconclusive"):
            raise ValueError("unknown verification outcome")
        return self._submit("verify", job=hex32(job), unit=hex32(unit), outcome=outcome, evidence=hex32(evidence))

    def challenge(self, job, unit, reason, evidence):
        uint(reason,8,"reason")
        if reason > 2:
            raise ValueError("unknown challenge reason")
        return self._submit("challenge",job=hex32(job),unit=hex32(unit),reason=reason,evidence=hex32(evidence))

    def arbitrate(self, job, unit, outcome, evidence):
        if outcome not in ("Pass", "Fail", "Inconclusive"):
            raise ValueError("unknown arbitration outcome")
        return self._submit("arbitrate",job=hex32(job),unit=hex32(unit),outcome=outcome,evidence=hex32(evidence))

    def finalize(self, job, unit):
        return self._submit("finalize", job=hex32(job), unit=hex32(unit))

    def claim(self, job, unit):
        return self._submit("claim", job=hex32(job), unit=hex32(unit))

    def refund(self, job):
        return self._submit("refund", job=hex32(job))

    def cancel(self, job):
        return self._submit("cancel", job=hex32(job))

    def register_provider(self, signing_key, beneficiary, operator, island, proof):
        return self._submit("register_provider",signing_key=hex32(signing_key),beneficiary=beneficiary,operator=hex32(operator),island=hex32(island),proof="0x"+fixed_bytes(proof,64,"proof").hex())

    def reserve_bundle(self, job, contracts):
        if not isinstance(contracts,list) or not 1 <= len(contracts) <= 16:
            raise ValueError("bundle requires 1..16 offers")
        return self._submit("reserve_bundle",job=hex32(job),contracts=contracts)

    def bond(self, amount_raw):
        return self._submit("bond", amount=uint(amount_raw,128,"amount_raw"))

    def unbond(self, amount_raw):
        return self._submit("unbond", amount=uint(amount_raw,128,"amount_raw"))

    def lookup_receipt_finalized(self, receipt):
        if not isinstance(receipt,ComputeReceipt):
            raise ValueError('typed receipt required')
        unit=hex32(receipt.unit_id)
        observed=self.snapshot(receipt.job_id,[unit])
        stored=observed['units'].get(unit)
        if not stored or stored.get('receipt_hash') is None:
            return None
        try:
            if hex32(stored['receipt_hash']) != hex32(receipt.receipt_id):
                return None
        except ValueError:
            return None
        return observed

    def snapshot(self, job, units=()):
        block = self.substrate.get_chain_finalised_head()
        if not block:
            raise ConnectionError("finalized head unavailable")
        def query(storage, params):
            result = self.substrate.query("ComputeSettlement", storage, params=params, block_hash=block)
            return result.value if hasattr(result,"value") else result
        ledger = query("Jobs",[hex32(job)])
        return {"finalized": True, "block_hash": str(block), "ledger": ledger,
                "units": {hex32(unit): query("Units",[hex32(job),hex32(unit)]) for unit in units}}


@dataclass(frozen=True)
class AuthorizationBinding:
    """Immutable local contract mapping, created when a trusted quote is adopted.

    spec carries the INTERNAL chain job ID; unit_id is the local DAG task ID.
    submit_until is an operator-chosen conservative Unix cutoff, independent
    of the chain's block-height deadline. island_hash maps the registered island
    to the scheduler's human-readable island_id.
    """
    spec: object
    unit_id: str
    chain_unit_id: str
    generation: int
    quote_hash: str
    input_manifest_hash: str
    island_id: str
    island_hash: str
    submit_until: int

    @property
    def reservation_id(self):
        from .compute_protocol import reservation_id
        return "0x"+reservation_id(self.spec.job_id,self.chain_unit_id,self.generation).hex()


class FinalizedAuthorizationReader:
    """Read actual settlement storage into scheduler authorization observations.

    binding_reader(reservation_id) returns an immutable AuthorizationBinding
    from the trusted quote registry. All chain fields come from a single
    finalized head on the supplied trusted RPC. Control persists first-seen
    finality timestamps so a process restart cannot refresh a stalled head.
    """
    def __init__(self, substrate, *, binding_reader, clock, max_seen=4096):
        if type(max_seen) is not int or max_seen < 1:
            raise ValueError("max_seen must be a positive integer")
        self.substrate = substrate
        self.binding_reader = binding_reader
        self.clock = clock
        self._max_seen = max_seen
        self._seen = OrderedDict()
        self._lock = threading.Lock()

    def __call__(self, requested_reservation_id):
        from .compute.job import JobSpec
        from .compute.scheduler import FinalizedAuthorization
        binding = self.binding_reader(requested_reservation_id)
        if not isinstance(binding,AuthorizationBinding) or not isinstance(binding.spec,JobSpec):
            raise PermissionError("unknown immutable reservation binding")
        try:
            if hex32(binding.reservation_id) != hex32(requested_reservation_id):
                raise PermissionError("reservation binding mismatch")
        except ValueError as exc:
            raise PermissionError("reservation binding mismatch") from exc
        if binding.unit_id not in {task.task_id for task in binding.spec.tasks}:
            raise PermissionError("unit not in immutable job DAG")
        uint(binding.submit_until,64,"submit_until")
        block = self.substrate.get_chain_finalised_head()
        if not block:
            raise ConnectionError("finalized head unavailable")
        height = self.substrate.get_block_number(block)
        uint(height,64,"finalized_head")
        def query(storage,params):
            result = self.substrate.query("ComputeSettlement",storage,params=params,block_hash=block)
            return result.value if hasattr(result,"value") else result
        ledger = query("Jobs",[hex32(binding.spec.job_id)])
        unit = query("Units",[hex32(binding.spec.job_id),hex32(binding.chain_unit_id)])
        if not isinstance(ledger,dict) or not isinstance(unit,dict):
            raise PermissionError("reservation not finalized on chain")
        terms = unit["terms"]
        expected_spec_hash = "0x"+binding.spec.spec_hash.removeprefix("sha256:")
        if (hex32(ledger['spec_hash']) != expected_spec_hash or
            uint(terms['generation'],32,'generation') != binding.generation or
            hex32(terms['quote_hash']) != hex32(binding.quote_hash) or
            hex32(terms['image_digest']) != "0x"+binding.spec.image_digest.removeprefix('sha256:') or
            hex32(terms['input_manifest_hash']) != hex32(binding.input_manifest_hash)):
            raise PermissionError("finalized contract differs from immutable job/quote")
        profile = query("Providers",[terms['provider']])
        if not isinstance(profile,(tuple,list)) or len(profile)!=4:
            raise PermissionError("finalized registered provider required")
        key,beneficiary,operator,island = profile
        if (hex32(key) != hex32(terms['signing_key']) or not _same_account(beneficiary, terms['beneficiary']) or hex32(island) != hex32(binding.island_hash)):
            raise PermissionError("provider identity or island binding mismatch")
        state=unit['state']
        if state not in {'Offered','Reserved','Pending','Verified','Disputed','Claimable','Paid','Refunded'}:
            raise PermissionError("unknown settlement state")
        price = uint(terms['price'],128,'price')
        submit_by = uint(terms['submit_by'],64,'submit_by')
        now = self.clock()
        uint(now,64,'clock')
        timestamp=self.substrate.query('Timestamp','Now',params=[],block_hash=block)
        timestamp=timestamp.value if hasattr(timestamp,'value') else timestamp
        chain_time=uint(timestamp,64,'finalized timestamp')//1000
        if chain_time==0 or chain_time>now+5:
            raise PermissionError('unverifiable finalized block time')
        observation_time=min(now,chain_time)
        block_key = str(block)
        with self._lock:
            if block_key in self._seen:
                observed = self._seen[block_key]
                self._seen.move_to_end(block_key)
            else:
                observed = observation_time
                self._seen[block_key] = observed
                while len(self._seen) > self._max_seen:
                    self._seen.popitem(last=False)
        return FinalizedAuthorization(
            reservation_id=binding.reservation_id,generation=binding.generation,
            provider_id=terms['provider'],island_id=binding.island_id,
            quote_hash=hex32(terms['quote_hash']),maximum_raw=price,
            submit_until=binding.submit_until,finalized_block_hash=str(block),
            observed_at=observed,finalized=True,job_id=binding.spec.job_id,
            unit_id=binding.unit_id,job_spec_hash=binding.spec.spec_hash,
            chain_submit_until=submit_by,finalized_head=height,
            accepts_receipts=state=='Reserved' and height<=submit_by,
            pending_payment=state in {'Pending','Verified','Disputed','Claimable'},
            terminal=state in {'Paid','Refunded'},payment_rights_extinguished=state in {'Paid','Refunded'},
            settled_charge_raw=price if state=='Paid' else 0)
