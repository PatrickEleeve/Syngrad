"""Real Docker/HTTPS acceptance is explicit opt-in; no image is ever pulled."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import pytest

SCRIPT=Path(__file__).resolve().parents[2]/'scripts/compute_remote_smoke.py'


def test_remote_smoke_cli_explains_fixture_chain_boundary():
    result=subprocess.run([sys.executable,str(SCRIPT),'--help'],check=True,capture_output=True,text=True,timeout=10)
    assert 'CHAIN AUTH IS A FIXTURE' in result.stdout
    assert '--image' in result.stdout and '--root' in result.stdout


def test_remote_smoke_rejects_unpinned_image_without_running_docker(tmp_path):
    run_smoke=runpy.run_path(str(SCRIPT))['run_smoke']
    with pytest.raises(ValueError,match='digest-pinned'):
        run_smoke(image='alpine:latest',root=tmp_path/'bad-image')
    report=json.loads((tmp_path/'bad-image/result.json').read_text())
    assert report['status']=='FAIL' and report['chain_transactions']==0


def test_actual_remote_https_artifacts_oci_replay(tmp_path):
    image=os.environ.get('FLCHAIN_COMPUTE_REMOTE_SMOKE_IMAGE')
    if not image:pytest.skip('set FLCHAIN_COMPUTE_REMOTE_SMOKE_IMAGE to an already installed reviewed digest-pinned CPU image')
    run_smoke=runpy.run_path(str(SCRIPT))['run_smoke']
    report=run_smoke(image=image,root=tmp_path/'remote-oci')
    assert report['status']=='PASS'
    assert report['container_runs']==1
    assert report['result_reply_dropped'] is True
    assert report['worker_reopened'] is True and report['coordinator_queue_reopened'] is True
    assert report['final_worker_state']=='acknowledged'
    assert report['independent_fixture_verification']['status']=='PASS'
    assert report['output']['sum']==121 and report['output']['count']==6
    assert report['outbox_events']==1
    assert report['chain_authorization']=='MOCKED_LOCAL_FIXTURE_NOT_CHAIN_ACCEPTANCE'
    assert report['payment_authorized'] is False and report['chain_transactions']==0
