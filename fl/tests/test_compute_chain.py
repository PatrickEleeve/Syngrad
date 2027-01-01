from types import SimpleNamespace
import pytest
from flchain_fl.compute_chain import ComputeSettlementClient
from flchain_fl.compute_protocol import ComputeReceipt
from test_compute_protocol import vector

H="0x"+"ab"*32
class RPC:
    def __init__(self):
        self.calls=[]
        self.queries=[]
    def compose_call(self,**kw):
        self.calls.append(kw)
        return kw
    def create_signed_extrinsic(self,**kw):
        return kw
    def submit_extrinsic(self,extrinsic,**kw):
        assert kw=={"wait_for_inclusion":False,"wait_for_finalization":False}
        return SimpleNamespace(extrinsic_hash="0xtx")
    def get_chain_finalised_head(self):
        return "0xfinalized"
    def query(self,module,storage,**kw):
        self.queries.append((module,storage,kw))
        return SimpleNamespace(value={"available":42})


def test_direct_calls_match_runtime_and_broadcast_not_finality():
    rpc=RPC(); c=ComputeSettlementClient(rpc,object())
    from dataclasses import replace
    r=replace(ComputeReceipt.from_dict(vector()["receipt"]),usage_counter=0)
    results=[c.create_job(H,H,123),c.reserve(H,H,{"price":12}),c.accept(H,H),c.submit_receipt(r,bytes(64)),c.verify(H,H,"Inconclusive",H),c.challenge(H,H,2,H),c.arbitrate(H,H,"Pass",H),c.finalize(H,H),c.claim(H,H),c.refund(H),c.cancel(H),c.bond(10),c.unbond(10)]
    assert all(not x.finalized and x.transaction_hash=="0xtx" for x in results)
    assert [x['call_function'] for x in rpc.calls]==['create_job','reserve','accept','submit_receipt','verify','challenge','arbitrate','finalize','claim','refund','cancel','bond','unbond']
    assert rpc.calls[3]['call_params']=={"receipt":r.to_dict(),"signature":"0x"+"00"*64}


def test_all_snapshot_reads_pin_same_finalized_head():
    rpc=RPC(); c=ComputeSettlementClient(rpc,object())
    snapshot=c.snapshot(H,[H])
    assert snapshot['finalized'] is True
    assert len(rpc.queries)==2
    assert all(q[2]['block_hash']=="0xfinalized" for q in rpc.queries)
    rpc.get_chain_finalised_head=lambda:None
    with pytest.raises(ConnectionError):
        c.snapshot(H)


def test_transport_failure_never_retried():
    rpc=RPC(); c=ComputeSettlementClient(rpc,object())
    def fail(*args,**kwargs):
        raise TimeoutError("response lost")
    rpc.submit_extrinsic=fail
    with pytest.raises(TimeoutError):
        c.claim(H,H)
    assert len(rpc.calls)==1


def test_finalized_authorization_reader_actual_storage_and_control_binding(tmp_path):
    from flchain_fl.compute_chain import AuthorizationBinding,FinalizedAuthorizationReader
    from flchain_fl.compute import SQLiteControlPlane
    from test_compute_control import spec
    chain_spec=spec(job_id=H)
    binding=AuthorizationBinding(chain_spec,'unit',H,3,H,H,'island',H,200)
    price=10
    records={'Now':100000,'Jobs':{'spec_hash':'0x'+chain_spec.spec_hash[7:]},'Units':{'terms':{'generation':3,'quote_hash':H,'image_digest':'0x'+chain_spec.image_digest[7:],'input_manifest_hash':H,'provider':'provider','signing_key':H,'beneficiary':'payee','price':price,'submit_by':1000},'state':'Reserved'},'Providers':[H,'payee',H,H]}
    rpc=RPC(); now=[100]
    rpc.get_block_number=lambda block:900
    def query(module,storage,**kw):
        rpc.queries.append((module,storage,kw))
        return SimpleNamespace(value=records[storage])
    rpc.query=query
    reader=FinalizedAuthorizationReader(rpc,binding_reader=lambda _:binding,clock=lambda:now[0])
    auth=reader(binding.reservation_id)
    assert auth.finalized_head==900 and auth.chain_submit_until==1000
    assert auth.submit_until==200 and auth.observed_at==100
    assert all(q[2]['block_hash']=='0xfinalized' for q in rpc.queries)
    db=SQLiteControlPlane(tmp_path/'db',clock=lambda:now[0],authorization_reader=reader,max_finality_age=30)
    db.submit_job(chain_spec,'request'); epoch=db.acquire_coordinator('coordinator',50)
    db.authorize_unit('coordinator',epoch,H,'unit',binding.reservation_id)
    assert db.start_attempt('coordinator',epoch,H,'unit',10)==1
    now[0]=131
    with pytest.raises(PermissionError):
        reader(binding.reservation_id).require_executable(now[0],30)
    assert reader(binding.reservation_id).observed_at==100
    records['Jobs']['spec_hash']=H
    with pytest.raises(PermissionError,match='immutable'):
        reader(binding.reservation_id)
    records['Jobs']['spec_hash']='0x'+chain_spec.spec_hash[7:]
    records['Units']['state']='Paid'
    auth=reader(binding.reservation_id)
    assert auth.terminal and auth.payment_rights_extinguished and auth.settled_charge_raw==10
    records['Units']['state']='UnknownFutureState'
    with pytest.raises(PermissionError):
        reader(binding.reservation_id)
    db.close()


def test_first_observation_uses_finalized_chain_time_not_rpc_read_time():
    from flchain_fl.compute_chain import AuthorizationBinding,FinalizedAuthorizationReader
    from test_compute_control import spec
    s=spec(job_id=H)
    binding=AuthorizationBinding(s,'unit',H,1,H,H,'island',H,200)
    rpc=RPC();rpc.get_block_number=lambda _:10
    records={'Jobs':{'spec_hash':'0x'+s.spec_hash[7:]},'Units':{'terms':{'generation':1,'quote_hash':H,'image_digest':'0x'+s.image_digest[7:],'input_manifest_hash':H,'provider':'p','signing_key':list(bytes.fromhex(H[2:])),'beneficiary':'b','price':10,'submit_by':1000},'state':'Reserved'},'Providers':[list(bytes.fromhex(H[2:])),'b',H,H],'Now':60000}
    rpc.query=lambda module,storage,**kw:SimpleNamespace(value=records[storage])
    auth=FinalizedAuthorizationReader(rpc,binding_reader=lambda _:binding,clock=lambda:100)(binding.reservation_id)
    assert auth.observed_at==60
    with pytest.raises(PermissionError): auth.require_executable(100,30)


def test_scoped_role_consent_uses_only_clients_own_signed_extrinsic():
    rpc=RPC();role_signer=object();c=ComputeSettlementClient(rpc,role_signer)
    captured=[]
    def sign(**kw):captured.append(kw);return kw
    rpc.create_signed_extrinsic=sign
    assert c.approve_role_contract(H,H,2,H,17).finalized is False
    assert c.withdraw_role_contract(H,H,3,H,19).finalized is False
    assert [item['call_function'] for item in rpc.calls]==['approve_role_contract','withdraw_role_contract']
    assert rpc.calls[0]['call_params']=={'job':H,'unit':H,'role':2,'quote_hash':H,'liability':17}
    assert rpc.calls[1]['call_params']['liability']==19
    assert all(item['keypair'] is role_signer for item in captured)
    for role in (True,1,4):
        with pytest.raises(ValueError):c.approve_role_contract(H,H,role,H,17)
    with pytest.raises(ValueError):c.withdraw_role_contract(H,H,2,H,2**128)
    assert len(captured)==2


def test_finalized_reader_bounds_seen_lru_and_normalizes_accounts():
    from flchain_fl.compute_chain import AuthorizationBinding, FinalizedAuthorizationReader
    from test_compute_control import spec

    ss58 = pytest.importorskip("flchain_fl._substrate.utils.ss58")
    payee_hex = "0x" + "55" * 32
    payee_ss58 = ss58.ss58_encode(payee_hex[2:], ss58_format=42)
    s = spec(job_id=H)
    binding = AuthorizationBinding(s, "unit", H, 1, H, H, "island", H, 200)
    head = ["0x" + "00" * 32]
    rpc = RPC()
    rpc.get_chain_finalised_head = lambda: head[0]
    rpc.get_block_number = lambda _: 10
    records = {
        "Jobs": {"spec_hash": "0x" + s.spec_hash[7:]},
        "Units": {
            "terms": {
                "generation": 1,
                "quote_hash": H.upper().replace("0X", "0x"),
                "image_digest": "0x" + s.image_digest[7:],
                "input_manifest_hash": H,
                "provider": "p",
                "signing_key": H,
                "beneficiary": payee_ss58,
                "price": 10,
                "submit_by": 1000,
            },
            "state": "Reserved",
        },
        "Providers": [H, payee_hex, H, H],
        "Now": 100000,
    }
    rpc.query = lambda module, storage, **kw: SimpleNamespace(value=records[storage])
    reader = FinalizedAuthorizationReader(
        rpc, binding_reader=lambda _: binding, clock=lambda: 100, max_seen=2
    )
    # Uppercase reservation_id & SS58 vs hex beneficiary must normalize cleanly.
    upper_rid = "0x" + binding.reservation_id[2:].upper()
    assert reader(upper_rid).reservation_id == binding.reservation_id
    for i in range(5):
        head[0] = "0x" + f"{i:064x}"
        reader(binding.reservation_id)
    assert len(reader._seen) == 2
    assert list(reader._seen.keys()) == ["0x" + f"{3:064x}", "0x" + f"{4:064x}"]
