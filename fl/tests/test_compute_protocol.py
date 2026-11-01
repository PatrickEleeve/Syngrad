import json
from dataclasses import replace
from pathlib import Path
import pytest
from flchain_fl.compute_protocol import ComputeReceipt, cmp_to_raw, raw_to_cmp, reservation_id


def vector():
    return json.loads((Path(__file__).parents[2]/"protocol/compute-v1-vectors.json").read_text())


def test_exact_amount_boundaries():
    for raw in (0,1,10**12-1,10**12,10**24+1,2**128-1):
        assert cmp_to_raw(raw_to_cmp(raw)) == raw
    assert cmp_to_raw("123456789012345678.123456789012") == 123456789012345678123456789012
    assert raw_to_cmp(1)=="0.000000000001"


@pytest.mark.parametrize("value",[1,True,1.1,"-1","1e3","NaN","1.0000000000001"," 1","1.",".1",str(2**128)])
def test_bad_amounts(value):
    with pytest.raises(ValueError):
        cmp_to_raw(value)


def test_golden_fixed_scale_and_id():
    v=vector()
    r=ComputeReceipt.from_dict(v["receipt"])
    assert "0x"+r.scale_bytes().hex()==v["scale_hex"]
    assert "0x"+r.signing_payload().hex()==v["signing_payload_hex"]
    assert r.receipt_id==v["receipt_id"]
    assert len(r.scale_bytes())==356
    assert ComputeReceipt.from_dict(r.to_dict())==r
    assert r.reservation_id==reservation_id(r.job_id,r.unit_id,r.generation)


def test_every_bound_field_changes_signing_payload():
    r=ComputeReceipt.from_dict(vector()["receipt"])
    for field in ("genesis_hash","quote_hash","provider_key","image_digest","input_manifest_hash","output_manifest_hash","evidence_hash"):
        changed=replace(r,**{field:bytes([99])*32})
        assert changed.receipt_id != r.receipt_id
    for field in ("charge_raw","usage_counter","nonce"):
        assert replace(r,**{field:getattr(r,field)+1}).receipt_id != r.receipt_id
    for field in ("generation","job_id","unit_id"):
        with pytest.raises(ValueError,match="reservation_id"):
            replace(r,**{field:8 if field=="generation" else bytes([99])*32})


def test_signer_verifier_ports_receive_raw_canonical_bytes():
    r=ComputeReceipt.from_dict(vector()["receipt"])
    class Signer:
        crypto_type=1
        public_key=r.provider_key
        def sign(self,data):
            assert data==r.signing_payload()
            return bytes([42])*64
    assert r.sign(Signer())==bytes([42])*64
    assert r.verify_signature(bytes([42])*64,lambda public,payload,sig: public==r.provider_key and payload==r.signing_payload() and sig==bytes([42])*64)
    assert not r.verify_signature(bytes(64),lambda *_:None)
    Signer.crypto_type=0
    with pytest.raises(ValueError,match="sr25519"):
        r.sign(Signer())


@pytest.mark.parametrize("field,value",[("generation",True),("generation",2**32),("charge_raw",2**128),("nonce",-1),("usage_counter",1.0),("output_manifest_hash",bytes(32)),("evidence_hash",bytes(32))])
def test_receipt_invalid_values(field,value):
    data=vector()["receipt"]
    data[field]=value
    with pytest.raises(ValueError):
        ComputeReceipt.from_dict(data)


def test_native_sr25519_signature_and_cross_chain_replay_rejected():
    sr25519=pytest.importorskip('sr25519')
    from flchain_fl.compute_protocol import verify_sr25519
    public,secret=sr25519.pair_from_seed(bytes([17])*32)
    r=replace(ComputeReceipt.from_dict(vector()['receipt']),provider_key=public)
    signature=sr25519.sign((public,secret),r.signing_payload())
    assert r.verify_signature(signature,verify_sr25519)
    assert not replace(r,genesis_hash=bytes([99])*32).verify_signature(signature,verify_sr25519)
    assert not replace(r,quote_hash=bytes([99])*32).verify_signature(signature,verify_sr25519)


def test_canonical_quote_contract_golden_and_field_binding():
    from flchain_fl.compute_protocol import canonical_quote_hash,contract_scale_bytes,quote_signing_payload
    q=vector()['quote_example']; t=q['terms']
    assert '0x'+contract_scale_bytes(t).hex()==q['contract_scale_hex']
    assert '0x'+quote_signing_payload(q['genesis_hash'],q['job_id'],q['unit_id'],t).hex()==q['signing_payload_hex']
    assert canonical_quote_hash(q['genesis_hash'],q['job_id'],q['unit_id'],t)==q['quote_hash']
    for field,value in [('price',t['price']+1),('generation',t['generation']+1),('service','Audit'),('beneficiary','0x'+'ff'*32),('parent_unit','0x'+'12'*32)]:
        assert canonical_quote_hash(q['genesis_hash'],q['job_id'],q['unit_id'],{**t,field:value})!=q['quote_hash']
    for field in ('genesis_hash','job_id','unit_id'):
        args=[q[x] for x in ('genesis_hash','job_id','unit_id')]; args[('genesis_hash','job_id','unit_id').index(field)]='0x'+'ff'*32
        assert canonical_quote_hash(*args,t)!=q['quote_hash']


def test_signed_golden_example_native_verification():
    pytest.importorskip('sr25519')
    from flchain_fl.compute_protocol import verify_sr25519
    v=vector()['signed_example']; r=ComputeReceipt.from_dict(v['receipt'])
    assert r.receipt_id==v['receipt_id']
    assert r.verify_signature(v['signature'],verify_sr25519)
