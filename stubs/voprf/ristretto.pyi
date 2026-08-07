from collections.abc import Sequence
from typing import final

@final
class BlindedInput:
    """
    A blinded OPRF input from a client to be passed into an `Evaluator`.
    """
    @staticmethod
    def deserialize(data: bytes) -> BlindedInput:
        """
        Deserializing a(n)
        `BlindedInput`
        from `bytes`.
        """
    def serialize(self, /) -> bytes:
        """
        Serializing a(n)
        `BlindedInput`
        into `bytes` to be able to be passed over-the-wire, which can be deserialized back.
        """

@final
class Client:
    """
    A client in the RFC 9497 online protocol, which blinds messages and unblinds outputs from the
    server.
    
    A server may be instantiated using `Client.blind`, which takes in a `bytes` input and returns a
    following instantiation of a server and a `BlindedInput`, being the blinded form of the input of
    `blind`.
    """
    @staticmethod
    def blind(input: Sequence[int]) -> tuple[Client, BlindedInput]:
        """
        Blinds an arbitrary input from `bytes` and returns an instantiation of a `Client` and `BlindedInput`.
        
        This function may error if `input` is empty or is longer than 2^16 - 1.
        """
    def finalize(self, /, input: VerifiableOutput, public_key: PublicKey) -> bytes:
        """
        Unblinds an output from the server and verifies it with the accompanying proof from the
        server's public key, returning a `bytes` object of the unblinded output.
        
        This function may error if the proof provided by the server is invalid/does not verify
        properly with the public key.
        """
    @staticmethod
    def finalize_batch(clients: Sequence[Client], outputs: VerifiableBatchOutput, public_key: PublicKey) -> list[bytes]:
        """
        Unblinds all messages in a batch server output and verifies it with the accompanying proof
        verified with the server's public key, returning a list of `bytes` objects of the unblinded
        server outputs.
        
        This function may error if the number of messages is above 2^16 - 1, the proof could not be
        verified or the number of clients does not match the number of blinded outputs.
        """

@final
class EvaluatedElement:
    """
    A blinded output returned from the evaluator, which can be unblinded by a `Client`.
    """
    @staticmethod
    def deserialize(data: bytes) -> EvaluatedElement:
        """
        Deserializing a(n)
        `EvaluatedElement`
        from `bytes`.
        """
    def serialize(self, /) -> bytes:
        """
        Serializing a(n)
        `EvaluatedElement`
        into `bytes` to be able to be passed over-the-wire, which can be deserialized back.
        """

@final
class Evaluator:
    """
    The equivalent of a VOPRF "server" in the RFC 9497 OPRF protocol. The server can take in a `BlindedInput`,
    through `Evaluator.evaluate` to return a verifiable blinded output to the client.
    
    A server can be instantiated (through its default initializer) through a random input of exactly 32 bytes,
    equivalent to `Evaluator.from_seed` with an empty info string, or from a seed through a randomly
    generated `seed` and `info` bytes. The `seed` should be kept completely secret, but `info` *can*
    be public information.
    """
    def __new__(cls, /, random: bytes) -> Evaluator: ...
    def evaluate(self, /, input: BlindedInput) -> VerifiableOutput:
        """
        Takes in a blinded OPRF input in the form of a `BlindedInput`, and returns a `VerifiableOutput`
        consisting of the blinded input and an accompanying verifiable proof that the specified
        output was computed by a server holding the given public key.
        
        Equivalent of `BlindEvaluate` in RFC 9497.
        """
    def evaluate_batch(self, /, messages: Sequence[BlindedInput]) -> VerifiableBatchOutput:
        """
        Takes in a list of `BlindedInput`s and returns a `VerifiableBatchOutput`, consisting of a
        batch output which can be verified and recomputed in batch by their respective clients.
        
        This may error if more than 2^16 - 1 messages are passed in.
        """
    def evaluate_known_input(self, /, input: bytes) -> bytes:
        """
        Takes in a known input in the form of `bytes` and returns the raw OPRF output in `bytes`.
        
        Equivalent of OPRF `Evaluate` in RFC 9497.
        
        This function may error if the input is longer than 2^16 - 1.
        """
    @staticmethod
    def from_seed(seed: bytes, info: bytes) -> Evaluator:
        """
        Instantiates a new `Evaluator` from a random `seed` and `info` byte string, equivalent to
        the `DeriveKeyPair` function in RFC 9497.
        
        This function errors when seed is not 32 bytes, or the `seed` and `info` string together are
        longer than 2^16 - 4.
        """
    @property
    def public_key(self, /) -> PublicKey:
        """
        The VOPRF server's public key.
        """

@final
class Proof:
    """
    A proof returned from the server which can validate an `EvaluatedElement`.
    """
    @staticmethod
    def deserialize(data: bytes) -> Proof:
        """
        Deserializing a(n)
        `Proof`
        from `bytes`.
        """
    def serialize(self, /) -> bytes:
        """
        Serializing a(n)
        `Proof`
        into `bytes` to be able to be passed over-the-wire, which can be deserialized back.
        """

@final
class PublicKey:
    @staticmethod
    def deserialize(raw: bytes) -> PublicKey:
        """
        Deserializes raw `bytes` into a `PublicKey`.
        
        This function may error if the input is an invalid `PublicKey` representation.
        """
    def serialize(self, /) -> bytes:
        """
        Serializes a `PublicKey` into a `bytes` form to be transmitted over-the-wire.
        """

@final
class VerifiableBatchOutput:
    @staticmethod
    def deserialize(data: Sequence[int]) -> VerifiableBatchOutput:
        """
        Deserializes a `VerifiableBatchOutput` from `bytes`.
        
        This function may error if the input data is an invalid `VerifiableBatchOutput`
        representation.
        """
    def serialize(self, /) -> bytes:
        """
        Serializes a `VerifiableBatchOutput` into a `bytes` form to be able to be passed over-the-wire,
        including its proof and blinded output(s).
        """

@final
class VerifiableOutput:
    """
    A verifiable output returned from the server, consisting of the blinded output and proof, which
    can be finalized by a `Client`.
    """
    @staticmethod
    def deserialize(data: Sequence[int]) -> VerifiableOutput:
        """
        Deserializes a `VerifiableOutput` from `bytes`.
        
        This function may error if the input data is an invalid `VerifiableOutput` representation.
        """
    def serialize(self, /) -> bytes:
        """
        Serializes a `VerifiableOutput` into a `bytes` form to be able to be passed over-the-wire,
        including its proof and blinded output.
        """
