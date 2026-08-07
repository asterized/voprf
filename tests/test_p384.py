from typing import final
from voprf import p384
import pytest


@pytest.mark.parametrize("seed,input", [(b"a" * 16, b"hello"), (b"b" * 32, b"hi!")])
def test_basic(seed: bytes, input: bytes):
    client, blinded = p384.Client.blind(input)

    server = p384.Evaluator(seed)
    server_output = server.evaluate(blinded)

    client_output = client.finalize(server_output, server.public_key)
    server_output = server.evaluate_known_input(input)

    assert client_output == server_output


# based from https://www.rfc-editor.org/rfc/rfc9497.html#name-voprf-mode-4 
@final
class TestRfc:
    SEED = bytes(bytearray.fromhex("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"))
    KEYINFO = bytes(bytearray.fromhex("74657374206b6579"))
    SERVER = p384.Evaluator.from_seed(SEED, KEYINFO)

    def seeding_test(self):
        PKSM = bytes(bytearray.fromhex("031d689686c611991b55f1a1d8f4305ccd6cb719446f660a30db61b7aa87b46acf59b7c0d4a9077b3da21c25dd482229a0"))    

        assert self.SERVER.public_key == PKSM

    @pytest.mark.parametrize(
        "inputs,outputs",
        [
            (
                [bytes(bytearray.fromhex("00"))],
                [bytes(bytearray.fromhex("3333230886b562ffb8329a8be08fea8025755372817ec969d114d1203d026b4a622beab60220bf19078bca35a529b35c"))]
            ),
            (
                [bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"))],
                [bytes(bytearray.fromhex("b91c70ea3d4d62ba922eb8a7d03809a441e1c3c7af915cbc2226f485213e895942cd0f8580e6d99f82221e66c40d274f"))]
            ),
            (
                [bytes(bytearray.fromhex("00")), bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"))],
                [
                    bytes(bytearray.fromhex("3333230886b562ffb8329a8be08fea8025755372817ec969d114d1203d026b4a622beab60220bf19078bca35a529b35c")),
                    bytes(bytearray.fromhex("b91c70ea3d4d62ba922eb8a7d03809a441e1c3c7af915cbc2226f485213e895942cd0f8580e6d99f82221e66c40d274f"))
                ]
            )
        ]
    )
    def test_batches(self, inputs: list[bytes], outputs: list[bytes]):
        clients = [p384.Client.blind(input) for input in inputs]

        elements = self.SERVER.evaluate_batch(
            list(
                map(lambda client: p384.BlindedInput.deserialize(client[1].serialize()), clients)
            )
        )

        voprf_outputs = p384.Client.finalize_batch(
            list(map(lambda client: client[0], clients)),
            p384.VerifiableBatchOutput.deserialize(elements.serialize()),
            p384.PublicKey.deserialize(self.SERVER.public_key.serialize())
        )

        assert voprf_outputs == outputs

    @pytest.mark.parametrize(
        "input,output",
        [
            (
                bytes(bytearray.fromhex("00")),
                bytes(bytearray.fromhex("3333230886b562ffb8329a8be08fea8025755372817ec969d114d1203d026b4a622beab60220bf19078bca35a529b35c"))
            ),
            (
                bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")),
                bytes(bytearray.fromhex("b91c70ea3d4d62ba922eb8a7d03809a441e1c3c7af915cbc2226f485213e895942cd0f8580e6d99f82221e66c40d274f"))
            ),
        ]
    )
    def test_single(self, input: bytes, output: bytes):
        client = p384.Client.blind(input)

        element = self.SERVER.evaluate(
            p384.BlindedInput.deserialize(client[1].serialize())
        )

        voprf_output = client[0].finalize(element, self.SERVER.public_key)
        assert voprf_output == output

