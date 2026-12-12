"""Fixed public test vectors for the bundled Substrate client."""

import pytest

client = pytest.importorskip("flchain_fl._substrate")


def test_sr25519_alice_sign_and_verify():
    alice = client.Keypair.create_from_uri("//Alice")
    assert alice.ss58_address == "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
    signature = alice.sign(b"syngrad")
    assert alice.verify(b"syngrad", signature)
    assert not alice.verify(b"changed", signature)


def test_secp256k1_public_key_and_bip32_derivation():
    from flchain_fl._substrate.utils.ecdsa_helpers import (
        PublicKey, mnemonic_to_ecdsa_private_key,
    )

    generator = PublicKey((1).to_bytes(32, "big"))
    assert bytes(generator).hex() == (
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )
    assert generator.address() == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    # Public BIP39 test mnemonic, Ethereum path m/44'/60'/0'/0/0.
    key = mnemonic_to_ecdsa_private_key("abandon " * 11 + "about")
    assert key.hex() == "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"
    with pytest.raises(ValueError):
        PublicKey(bytes(32))
