mod elements;
pub(crate) mod helpers;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use voprf::{BlindedElement, EvaluationElement, Ristretto255, VoprfClient, VoprfClientBlindResult, VoprfServer, VoprfServerBatchEvaluateResult, VoprfServerEvaluateResult};
use rand::rngs::OsRng;

use elements::{EvaluatedElement, BlindedInput, Proof, VerifiableOutput, VerifiableBatchOutput};

use crate::elements::PublicKey;

use std::borrow::Cow;

fn map_error(err: voprf::Error) -> PyErr {
    match err {
        voprf::Error::Batch => PyValueError::new_err("invalid element in messages"),
        voprf::Error::ProofVerification => PyValueError::new_err("could not verify proof"),
        voprf::Error::DeriveKeyPair => PyValueError::new_err("`seed` and `info` combined must be shorter than 2^16 - 4"),
        voprf::Error::Protocol => PyValueError::new_err("key generation could not be completed"),
        voprf::Error::Deserialization => PyValueError::new_err("failed to deserialize client"),
        _ => PyValueError::new_err(format!("error: {:?}", err))
    }
}

/// The equivalent of a Ristretto-255 VOPRF "server" in the RFC 9497 OPRF protocol. The server can take in a `BlindedInput`,
/// through `Evaluator.evaluate` to return a verifiable blinded output to the client.
///
/// A server can be instantiated (through its default initializer) through a random input of exactly 32 bytes,
/// equivalent to `Evaluator.from_seed` with an empty info string, or from a seed through a randomly
/// generated `seed` and `info` bytes. The `seed` should be kept completely secret, but `info` *can*
/// be public information.
#[pyclass]
struct Evaluator {
    state: VoprfServer<Ristretto255>,
}

#[pymethods]
impl Evaluator {
    #[new]
    fn new(random: &[u8]) -> PyResult<Self> {
        Self::from_seed(random, &[])
    }

    /// Instantiates a new `Evaluator` from a random `seed` and `info` byte string, equivalent to
    /// the `DeriveKeyPair` function in RFC 9497.
    ///
    /// This function errors when seed is not 32 bytes, or the `seed` and `info` string together are
    /// longer than 2^16 - 4.
    #[staticmethod]
    fn from_seed(seed: &[u8], info: &[u8]) -> PyResult<Self> {
        if seed.len() != 32 {
            return Err(PyValueError::new_err("seed must be 32 bytes"))
        }

        let server = VoprfServer::new_from_seed(seed, info)
            .map_err(map_error)?;

        Ok(Self {
            state: server
        })
    }

    /// Takes in a blinded OPRF input in the form of a `BlindedInput`, and returns a `VerifiableOutput`
    /// consisting of the blinded input and an accompanying verifiable proof that the specified
    /// output was computed by a server holding the given public key.
    ///
    /// Equivalent of `BlindEvaluate` in RFC 9497.
    fn evaluate(&self, input: &BlindedInput) -> VerifiableOutput {
        let VoprfServerEvaluateResult { message, proof } = self.state.blind_evaluate(&mut OsRng, &input.inner);
 
        VerifiableOutput::new(EvaluatedElement::from_inner(message), Proof::from_inner(proof))
    }

    /// Takes in a known input in the form of `bytes` and returns the raw OPRF output in `bytes`.
    ///
    /// Equivalent of OPRF `Evaluate` in RFC 9497.
    ///
    /// This function may error if the input is longer than 2^16 - 1.
    fn evaluate_known_input(&self, input: &[u8]) -> PyResult<Cow<'_, [u8]>> {
        self.state.evaluate(input)
            .map(|x| Cow::Owned(x.to_vec()))
            .map_err(
                |_| PyValueError::new_err("invalid element")
            )
    }

    /// Takes in a list of `BlindedInput`s and returns a `VerifiableBatchOutput`, consisting of a
    /// batch output which can be verified and recomputed in batch by their respective clients.
    ///
    /// This may error if more than 2^16 - 1 messages are passed in.
    fn evaluate_batch(&self, messages: Vec<PyRefMut<BlindedInput>>) -> PyResult<VerifiableBatchOutput> {
        if messages.len() > u16::MAX as usize {
            return Err(PyValueError::new_err("too many messages"));
        }

        let VoprfServerBatchEvaluateResult { messages, proof } =
            self.state.batch_blind_evaluate(
                &mut OsRng,
                &messages
                    .into_iter()
                    .map(|m| m.inner.clone())
                    .collect::<Vec<BlindedElement<Ristretto255>>>()
            )
                .map_err(map_error)?;

        Ok(
            VerifiableBatchOutput::new(
                messages.iter()
                    .map(
                        |x| EvaluatedElement::from_inner(x.clone()))
                    .collect(),
                Proof::from_inner(proof)
            )
        )
    }

    /// The VOPRF server's public key.
    #[getter]
    fn public_key(&self) -> PublicKey {
        PublicKey::from_inner(self.state.get_public_key())
    }
}

/// A client in the RFC 9497 online protocol, which blinds messages and unblinds outputs from the
/// server.
///
/// A server may be instantiated using `Client.blind`, which takes in a `bytes` input and returns a
/// following instantiation of a server and a `BlindedInput`, being the blinded form of the input of
/// `blind`.
#[pyclass]
struct Client {
    state: VoprfClient<Ristretto255>,

    input: Vec<u8>
}

#[pymethods]
impl Client {
    /// Blinds an arbitrary input from `bytes` and returns an instantiation of a `Client` and `BlindedInput`.
    ///
    /// This function may error if `input` is empty or is longer than 2^16 - 1.
    #[staticmethod]
    fn blind(input: Vec<u8>) -> PyResult<(Self, BlindedInput)> {
        if input.len() == 0 {
            return Err(PyValueError::new_err("`input` cannot be empty"));
        }

        let VoprfClientBlindResult { message, state } = VoprfClient::blind(&input, &mut OsRng)
            .map_err(|_| PyValueError::new_err("`input` must be shorter than 2^16 - 1"))?;

        Ok((
            Self {
                state: state,
                input: input
            },

            BlindedInput::from_inner(message)
        ))
    }

    /// Unblinds an output from the server and verifies it with the accompanying proof from the
    /// server's public key, returning a `bytes` object of the unblinded output.
    ///
    /// This function may error if the proof provided by the server is invalid/does not verify
    /// properly with the public key.
    fn finalize(&self, input: &VerifiableOutput, public_key: &PublicKey) -> PyResult<Cow<'_, [u8]>> {
        Ok(Cow::Owned(
            self.state.finalize(
                &self.input,
                &input.output.inner,
                &input.proof.inner,
                public_key.inner
            )
                .map_err(|_| PyValueError::new_err("invalid proof"))?
                .to_vec()
        ))
    }

    /// Unblinds all messages in a batch server output and verifies it with the accompanying proof
    /// verified with the server's public key, returning a list of `bytes` objects of the unblinded
    /// server outputs.
    ///
    /// This function may error if the number of messages is above 2^16 - 1, the proof could not be
    /// verified or the number of clients does not match the number of blinded outputs.
    #[staticmethod]
    fn finalize_batch<'a>(clients: Vec<PyRef<Self>>, outputs: &VerifiableBatchOutput, public_key: &PublicKey) -> PyResult<Vec<Cow<'a, [u8]>>> {
        if outputs.output.len() != clients.len() {
            return Err(PyValueError::new_err("the number of clients must match the number of blinded outputs"));
        }

        if clients.len() > u16::MAX as usize {
            return Err(PyValueError::new_err("number of messages must be less than 2^16"));
        }

        let c: Vec<&Vec<u8>> = clients.iter().map(|x| &x.input).collect();
        Ok(
            VoprfClient::<Ristretto255>
                ::batch_finalize::<&&Vec<u8>, Vec<&Vec<u8>>, Vec<VoprfClient<Ristretto255>>, Vec<EvaluationElement<Ristretto255>>>
            (
                &c,
                &clients.iter().map(|x| x.state.clone()).collect(),
                &outputs.output.iter().map(|x| x.inner.clone()).collect(),
                &outputs.proof.inner,
                public_key.inner
            )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| PyValueError::new_err("failed to validate proof"))?
                .iter()
                .map(|x| Cow::Owned(x.to_vec()))
                .collect()
        )
    }
}

#[pymodule]
#[pyo3(name = "_voprf")]
mod _voprf {
    #[pymodule_export]
    use super::{Evaluator, Client};

    #[pymodule_export]
    use super::elements::{BlindedInput, EvaluatedElement, Proof, VerifiableOutput, VerifiableBatchOutput};
}
