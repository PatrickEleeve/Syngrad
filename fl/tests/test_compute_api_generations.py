"""API/control lifecycle integration; settlement is an explicit stateful port."""
from dataclasses import asdict
import json
import sqlite3
from flchain_fl.compute import SQLiteControlPlane,FinalizedAuthorization
from flchain_fl.compute_api import ComputeAPI,Principal,Quote,IdempotencyJournal,namespaced_id,chain_unit_id
from flchain_fl.compute_chain import Submission
from flchain_fl.compute_protocol import reservation_id,canonical_quote_hash
from test_compute_control import spec
from test_compute_protocol import vector


class StatefulSettlement:
    def __init__(self):self.units={};self.calls=[];self.available=0
    def is_customer(self,_):return True
    def create_job(self,job,hash,budget):self.available=budget;self.job=job;return Submission('fund')
    def reserve(self,job,unit,terms):
        assert unit not in self.units,'runtime Units is immutable: Exists'
        assert self.available>=terms['price']
        self.available-=terms['price'];self.units[unit]={'state':'Reserved','terms':dict(terms),'receipt_hash':'0x'+'00'*32};self.calls.append(('reserve',unit));return Submission('reserve')
    def refund_contract(self,unit):
        self.units[unit]['state']='Refunded';self.available+=self.units[unit]['terms']['price']
    def snapshot(self,job,units=()):return {'finalized':True,'block_hash':'0xfinal','ledger':{'available':self.available},'units':{unit:self.units.get(unit) for unit in units}}
    def submit_receipt(self,receipt,signature):
        unit='0x'+receipt.unit_id.hex();self.calls.append(('receipt',unit))
        if self.units[unit]['state']!='Reserved':raise ValueError('retired contract cannot accept new receipt')
        self.units[unit]['receipt_hash']=receipt.receipt_id;return Submission('receipt')


def test_generation_rebook_refund_history_receipts_and_journal_reopen(tmp_path):
    chain=StatefulSettlement();journal=IdempotencyJournal(tmp_path/'api')
    control=SQLiteControlPlane(tmp_path/'control',clock=lambda:100,authorization_reader=None)
    principal=Principal('tenant','customer',frozenset({'compute:read','compute:write'}))
    job=namespaced_id('tenant','job','job');quotes={}
    for gen in (1,2):
        terms={**vector()['quote_example']['terms'],'generation':gen,'price':10}
        terms['quote_hash']=canonical_quote_hash('0x'+'01'*32,job,chain_unit_id('tenant','job','unit',gen),terms)
        quotes[f'q{gen}']=Quote('tenant','job','unit',terms)
    api=ComputeAPI(control=control,authenticate=lambda _:principal,settlement_for=lambda _:chain,quote_reader=lambda tenant,key:quotes[key],journal=journal)
    assert api.handle('POST','/v1/jobs',{}, {'spec':asdict(spec()),'client_request_id':'job'})[0]==202
    stored=type(spec()).from_dict(json.loads(control.db.execute('SELECT spec FROM jobs').fetchone()[0]))
    def auth_reader(res):
        record=next(r for r in api.journal.contracts('tenant','job') if r['reservation_id']==res)
        value=chain.units[record['chain_unit_id']];terminal=value['state']=='Refunded'
        return FinalizedAuthorization(res,record['generation'],'provider','island',record['quote_hash'],10,200,'0xfinal',100,True,job,'unit',stored.spec_hash,1000,900,accepts_receipts=not terminal,terminal=terminal,payment_rights_extinguished=terminal)
    control.authorization_reader=auth_reader
    def accept(gen):return api.handle('POST','/v1/quotes/accept',{}, {'job_id':'job','quote_id':f'q{gen}','client_request_id':f'accept-{gen}'})
    assert accept(1)[0]==202
    first=journal.contracts('tenant','job')[0];epoch=control.acquire_coordinator('leader',50)
    control.authorize_unit('leader',epoch,job,'unit',first['reservation_id'])
    assert accept(2)[0]==409
    chain.refund_contract(first['chain_unit_id']);control.drain_unit('leader',epoch,job,'unit')
    assert accept(2)[0]==202
    records=journal.contracts('tenant','job');second=records[1]
    assert first['chain_unit_id']==namespaced_id('tenant','unit','unit')
    assert first['chain_unit_id']!=second['chain_unit_id'] and len(chain.units)==2
    control.authorize_unit('leader',epoch,job,'unit',second['reservation_id'])
    data=vector()['receipt'];data.update(generation=1,job_id=job,unit_id=first['chain_unit_id'],reservation_id=first['reservation_id'],quote_hash=first['quote_hash'],usage_counter=0)
    body={'job_id':'job','receipt':data,'provider_signature':'0x'+'11'*64}
    assert api.handle('POST','/v1/receipts',{},body)[0]==400
    assert chain.calls[-1]==('receipt',first['chain_unit_id'])
    assert chain.units[second['chain_unit_id']]['state']=='Reserved'
    changed={**data,'generation':2,'quote_hash':second['quote_hash'],'reservation_id':'0x'+reservation_id(job,first['chain_unit_id'],2).hex()}
    assert api.handle('POST','/v1/receipts',{}, {**body,'receipt':changed})[0]==403
    before=len(chain.calls);assert accept(1)[0]==202;assert len(chain.calls)==before
    journal.close();api.journal=IdempotencyJournal(tmp_path/'api')
    status,result=api.handle('GET','/v1/jobs/job',{})
    assert status==200 and result['contracts']==records
    assert result['units'][0]['current_contract']['reservation_id']==second['reservation_id']
    assert result['settlement']['units'][first['chain_unit_id']]['state']=='Refunded'
    assert result['settlement']['units'][second['chain_unit_id']]['state']=='Reserved'
    api.journal.close();control.close()


def test_legacy_journal_generation_two_is_quarantined_not_reinterpreted(tmp_path):
    path=tmp_path/'legacy';db=sqlite3.connect(path)
    db.execute('CREATE TABLE api_quotes(tenant TEXT,key TEXT,payload TEXT,PRIMARY KEY(tenant,key))')
    item={'tenant_id':'tenant','job_id':'job','unit_id':'unit','quote_id':'old-g2','terms':{'generation':2,'quote_hash':'0x'+'12'*32}}
    db.execute('INSERT INTO api_quotes VALUES(?,?,?)',('tenant','old-g2',json.dumps(item)));db.commit();db.close()
    journal=IdempotencyJournal(path)
    assert journal.is_legacy_quote('tenant','old-g2')
    legacy=journal.legacy_contracts('tenant','job')[0]
    assert legacy['migration_required'] and legacy['chain_unit_id']==namespaced_id('tenant','unit','unit')
    assert legacy['chain_unit_id']!=chain_unit_id('tenant','job','unit',2)
    assert journal.contracts('tenant','job')==[]
    journal.close();journal=IdempotencyJournal(path)
    assert journal.legacy_quotes()==[item]
    journal.close()
