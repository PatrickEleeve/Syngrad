"""Prepare installed two-host service configuration; does not rent or SSH.

The operator copies each node's inputs/artifact catalog and its own endpoint
credentials, starts the four APIs, then supplies agents-ready.json. No submitted
task selects endpoints, networking, keys, recovery mode or a Python command.
"""

from dataclasses import asdict
import json
import os


def configure_gpu_service(config, plan, root, profile, contracts, provider):
    from flchain_fl.compute import NodeProfile
    from flchain_fl.compute_cluster_pki import create_cluster_pki
    from flchain_fl.compute_general_gpu import POLICY_ID
    from flchain_fl.compute_distributed import IslandTrainingPolicy

    (root / "private/agent-environment.json").write_text(json.dumps({"GENERAL_SERVICE_CASE_DSN": os.environ["GENERAL_SERVICE_CASE_DSN"]}))
    policy = IslandTrainingPolicy.parse(plan["policy"])
    if len(policy.node_ids) != 2 or set(plan["nodes"]) != set(policy.node_ids):
        raise ValueError("exact two-node installed deployment required")
    config = dict(config)
    config.pop("general_profiles", None)
    config.pop("general_reference_workspace", None)
    config.update(device="cuda", general_gpu_profiles=[profile],
                  general_gpu_reference_workspace=str(root / "gpu-reference"))
    workers = {}
    endpoints = {"training": {}, "reference": {}}
    for index, node in enumerate(policy.node_ids):
        hardware = plan["nodes"][node]
        if tuple(hardware["gpu_devices"]) != policy.node_gpu_devices[index]:
            raise ValueError("measured GPU inventory differs from island lease")
        worker = NodeProfile(node, policy.island_id, provider, "amd64", profile["cpus"],
                             profile["memory_mib"], 1, hardware["gpu_model"], hardware["gpu_memory_mib"],
                             "local", 1, (POLICY_ID,), ("general-service",),
                             (config["registry_image"].split("@")[1],),
                             policy.measured_at, policy.measurement_ttl,
                             fabric=policy.docker_network_id,
                             topology_measured_at=policy.measured_at,
                             topology_ttl=policy.measurement_ttl)
        workers[node] = {"profile": asdict(worker), "gpu_devices": hardware["gpu_devices"],
                         "gpu_model": hardware["gpu_model"]}
        for purpose, port in (("training", 32441), ("reference", 32442)):
            pki = root / "private" / f"gpu-{purpose}-{node}"
            address = hardware["control_address"]
            if pki.exists():
                identities = json.loads((pki / "identities.json").read_text())
            else:
                identities = create_cluster_pki(pki, server_hosts=[address], workers=["controller", "intruder"])
            endpoint = dict(origin=f"https://{address}:{port}",
                            client_cert_file=str(pki / "workers/controller/cert.pem"),
                            client_key_file=str(pki / "workers/controller/key.pem"),
                            ca_file=str(pki / "ca.pem"),
                            server_sha256=identities["server_certificate_sha256"])
            endpoints[purpose][node] = endpoint
            if purpose == "training":
                workers[node]["tls_sha256"] = identities["workers"][0]["certificate_sha256"]
            workspace = root / f"gpu-{purpose}-{node}"
            agent = dict(version=2, rpc_url=plan["node_rpc_url"],
                         expected_genesis_hash=config["genesis_hash"], expected_spec_version=config["expected_spec_version"],
                         policy=asdict(policy), job=contracts["job"], binding=contracts["bindings"][0],
                         artifact_root=str(root / "artifacts"), artifact_principal="verifier",
                         input_cache_root=str(root), image=config["registry_image"], device="cuda",
                         general_gpu_profiles=[profile], control_dsn_env="GENERAL_SERVICE_CASE_DSN",
                         node_id=node, workspace_root=str(workspace), provider_account=provider,
                         coordinator_certificates={identities["workers"][0]["certificate_sha256"]: purpose + "-controller"},
                         general_mode="resume" if purpose == "training" else "replay",
                         host=address, port=port, tls_cert_file=str(pki / "coordinator/cert.pem"),
                         tls_key_file=str(pki / "coordinator/key.pem"), tls_ca_file=str(pki / "ca.pem"))
            (root / "private" / f"agent-{purpose}-{node}.json").write_text(json.dumps(agent))
    config.update(workers=workers, unit_workers={"train": policy.node_ids[0]})
    config["gang"] = dict(policy=asdict(policy), rpc_url=config["rpc_url"],
                          expected_genesis_hash=config["genesis_hash"], expected_spec_version=config["expected_spec_version"],
                          control_dsn_env="GENERAL_SERVICE_CASE_DSN", nodes=endpoints["training"],
                          reference_nodes=endpoints["reference"], control_allowed_cidrs=plan["control_allowed_cidrs"])
    return config
