from typing import final
from voprf import ristretto
import pytest


@pytest.mark.parametrize("seed,input", [(b"a" * 16, b"hello"), (b"b" * 32, b"hi!")])
def test_basic(seed: bytes, input: bytes):
    client, blinded = ristretto.Client.blind(input)

    server = ristretto.Evaluator(seed)
    server_output = server.evaluate(blinded)

    client_output = client.finalize(server_output, server.public_key)
    server_output = server.evaluate_known_input(input)

    assert client_output == server_output


# based from https://www.rfc-editor.org/rfc/rfc9497.html#name-voprf-mode-4 
@final
class TestRfc:
    SEED = bytes(bytearray.fromhex("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"))
    KEYINFO = bytes(bytearray.fromhex("74657374206b6579"))
    SERVER = ristretto.Evaluator.from_seed(SEED, KEYINFO)

    def seeding_test(self):
        PKSM = bytes(bytearray.fromhex("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e"))

        assert self.SERVER.public_key == PKSM

    @pytest.mark.parametrize(
        "inputs,outputs",
        [
            (
                [bytes(bytearray.fromhex("00"))],
                [bytes(bytearray.fromhex("b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"))]
            ),
            (
                [bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"))],
                [bytes(bytearray.fromhex("8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"))]
            ),
            (
                [bytes(bytearray.fromhex("00")), bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"))],
                [
                    bytes(bytearray.fromhex("b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c")),
                    bytes(bytearray.fromhex("8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"))
                ]
            )
        ]
    )
    def test_batches(self, inputs: list[bytes], outputs: list[bytes]):
        clients = [ristretto.Client.blind(input) for input in inputs]

        elements = self.SERVER.evaluate_batch(
            list(
                map(lambda client: ristretto.BlindedInput.deserialize(client[1].serialize()), clients)
            )
        )

        voprf_outputs = ristretto.Client.finalize_batch(
            list(map(lambda client: client[0], clients)),
            ristretto.VerifiableBatchOutput.deserialize(elements.serialize()),
            ristretto.PublicKey.deserialize(self.SERVER.public_key.serialize())
        )

        assert voprf_outputs == outputs

    @pytest.mark.parametrize(
        "input,output",
        [
            (
                bytes(bytearray.fromhex("00")),
                bytes(bytearray.fromhex("b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c"))
            ),
            (
                bytes(bytearray.fromhex("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")),
                bytes(bytearray.fromhex("8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6"))
            ),
        ]
    )
    def test_single(self, input: bytes, output: bytes):
        client = ristretto.Client.blind(input)

        element = self.SERVER.evaluate(
            ristretto.BlindedInput.deserialize(client[1].serialize())
        )

        voprf_output = client[0].finalize(element, self.SERVER.public_key)
        assert voprf_output == output

