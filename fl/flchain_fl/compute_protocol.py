"""Compute v1 exact amounts and canonical receipt wire encoding.

These are application receipts, independent of FL training completion receipts.
JSON is transport only; signatures cover fixed SCALE bytes.
"""
from dataclasses import dataclass, fields
import hashlib
import re

DECIMALS = 12
RAW_PER_CMP = 10**DECIMALS
MAX_BALANCE = 2**128 - 1
RECEIPT_DOMAIN = b"FLCHAIN_COMPUTE_RECEIPT_V1"


def uint(value, bits, name):
    if type(value) is not int or not 0 <= value < 2**bits:
        raise ValueError(f"{name} must be u{bits}")
    return value


def cmp_to_raw(amount: str) -> int:
    """Parse unsigned plain decimal CMP exactly; never round or accept floats."""
    if not isinstance(amount, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,12})?", amount):
        raise ValueError("CMP amount must be a decimal string with at most 12 places")
    whole, _, fraction = amount.partition(".")
    return uint(int(whole) * RAW_PER_CMP + int(fraction.ljust(12, "0") or "0"), 128, "amount")


def raw_to_cmp(raw: int) -> str:
    uint(raw, 128, "raw")
    whole, fraction = divmod(raw, RAW_PER_CMP)
    return f"{whole}.{fraction:012d}"


def fixed_bytes(value, size, name):
    if isinstance(value, str):
        if not re.fullmatch(r"0x[0-9a-fA-F]{" + str(size * 2) + r"}", value):
            raise ValueError(f"{name} must be 0x-prefixed {size}-byte hex")
        value = bytes.fromhex(value[2:])
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"{name} must be {size} bytes")
    return value


def reservation_id(job_id, unit_id, generation):
    payload = fixed_bytes(job_id, 32, "job_id") + fixed_bytes(unit_id, 32, "unit_id")
    payload += uint(generation, 32, "generation").to_bytes(4, "little")
    return hashlib.blake2b(payload, digest_size=32).digest()


@dataclass(frozen=True)
class ComputeReceipt:
    genesis_hash: bytes
    job_id: bytes
    unit_id: bytes
    reservation_id: bytes
    provider_key: bytes
    generation: int
    quote_hash: bytes
    image_digest: bytes
    input_manifest_hash: bytes
    output_manifest_hash: bytes
    charge_raw: int
    usage_counter: int
    nonce: int
    evidence_hash: bytes

    def __post_init__(self):
        for f in fields(self):
            if f.name in {"generation", "charge_raw", "usage_counter", "nonce"}:
                bits = {"generation": 32, "charge_raw": 128, "usage_counter": 64, "nonce": 64}[f.name]
                uint(getattr(self, f.name), bits, f.name)
            else:
                object.__setattr__(self, f.name, fixed_bytes(getattr(self, f.name), 32, f.name))
        if self.reservation_id != reservation_id(self.job_id, self.unit_id, self.generation):
            raise ValueError("reservation_id does not bind job, unit and generation")
        if self.evidence_hash == bytes(32) or self.output_manifest_hash == bytes(32):
            raise ValueError("output and evidence commitments are required")

    def scale_bytes(self):
        parts = []
        for f in fields(self):
            value = getattr(self, f.name)
            if type(value) is int:
                size = {"generation": 4, "charge_raw": 16, "usage_counter": 8, "nonce": 8}[f.name]
                parts.append(value.to_bytes(size, "little"))
            else:
                parts.append(value)
        return b"".join(parts)

    def signing_payload(self):
        return RECEIPT_DOMAIN + self.scale_bytes()

    @property
    def receipt_id(self):
        return "0x" + hashlib.blake2b(self.signing_payload(), digest_size=32).hexdigest()

    def to_dict(self):
        return {f.name: ("0x" + value.hex() if type(value := getattr(self, f.name)) is bytes else value)
                for f in fields(self)}

    @classmethod
    def from_dict(cls, value):
        if not isinstance(value, dict) or set(value) != {f.name for f in fields(cls)}:
            raise ValueError("receipt requires exactly the v1 fields")
        return cls(**value)

    def sign(self, signer):
        """Signer is an sr25519 keypair/port signing raw bytes (not JSON/hash)."""
        if fixed_bytes(signer.public_key, 32, "signer key") != self.provider_key:
            raise ValueError("signer does not match provider key")
        # substrate-interface crypto_type 1 is sr25519. Refuse other algorithms.
        if getattr(signer, "crypto_type", None) != 1:
            raise ValueError("compute v1 requires an sr25519 signer")
        return fixed_bytes(signer.sign(self.signing_payload()), 64, "signature")

    def verify_signature(self, signature, verifier):
        """Trusted sr25519 verifier port: (public_key, payload, signature)->bool."""
        return verifier(self.provider_key, self.signing_payload(), fixed_bytes(signature, 64, "signature")) is True


def verify_sr25519(public_key, payload, signature):
    """Native sr25519 verification; requires the optional substrate dependency."""
    import sr25519
    signature=fixed_bytes(signature,64,"signature")
    public_key=fixed_bytes(public_key,32,"public_key")
    try:
        return sr25519.verify(signature,payload,public_key)
    except ValueError:
        return False


def provider_registration_payload(genesis_hash, provider, beneficiary, operator, island):
    return (
        b"FLCHAIN_COMPUTE_PROVIDER_V1"
        + fixed_bytes(genesis_hash, 32, "registration field")
        + account_id_bytes(provider)
        + account_id_bytes(beneficiary)
        + fixed_bytes(operator, 32, "registration field")
        + fixed_bytes(island, 32, "registration field")
    )


CONTRACT_FIELDS = ('service','maturity','provider','signing_key','beneficiary','verifier','arbitrator','quote_hash','image_digest','input_manifest_hash','parent_unit','audit_scope','parent_receipt','required_audits','generation','price','liability','submit_by','verify_by','challenge_period','arbitrate_by','challenge_deposit')


def account_id_bytes(value):
    if isinstance(value,str) and not value.startswith('0x'):
        from flchain_fl._substrate.utils.ss58 import ss58_decode
        value='0x'+ss58_decode(value)
    return fixed_bytes(value,32,'AccountId32')


def contract_scale_bytes(terms, *, zero_quote_hash=False):
    """Runtime AccountId32/u64-block Contract SCALE layout, in declaration order."""
    if not isinstance(terms,dict) or set(terms)!=set(CONTRACT_FIELDS):
        raise ValueError('contract requires exactly the v1 fields')
    result=[]
    for name in CONTRACT_FIELDS:
        value=terms[name]
        if name=='service':
            try: result.append(bytes([('Compute','Audit','ProtocolFee','ValidatorFee','Risk','Storage').index(value)]))
            except ValueError as exc: raise ValueError('unknown service kind') from exc
        elif name=='maturity':
            try: result.append(bytes([('SuccessOnly','IndependentEvidence').index(value)]))
            except ValueError as exc: raise ValueError('unknown maturity') from exc
        elif name=='parent_unit':
            result.append(b'\x00' if value is None else b'\x01'+fixed_bytes(value,32,name))
        elif name in ('required_audits','generation','price','liability','submit_by','verify_by','challenge_period','arbitrate_by','challenge_deposit'):
            bits=8 if name=='required_audits' else (128 if name in ('price','liability','challenge_deposit') else (64 if name in ('submit_by','verify_by','challenge_period','arbitrate_by') else 32))
            result.append(uint(value,bits,name).to_bytes(bits//8,'little'))
        elif name in ('provider','beneficiary','verifier','arbitrator'):
            result.append(account_id_bytes(value))
        else:
            result.append(bytes(32) if name=='quote_hash' and zero_quote_hash else fixed_bytes(value,32,name))
    return b''.join(result)


def quote_signing_payload(genesis_hash,job_id,unit_id,terms):
    return b'FLCHAIN_COMPUTE_QUOTE_V1'+b''.join(fixed_bytes(x,32,'quote binding') for x in (genesis_hash,job_id,unit_id))+contract_scale_bytes(terms,zero_quote_hash=True)


def canonical_quote_hash(genesis_hash,job_id,unit_id,terms):
    return '0x'+hashlib.blake2b(quote_signing_payload(genesis_hash,job_id,unit_id,terms),digest_size=32).hexdigest()
