use voprf::{BlindedElement, EvaluationElement, Group, Proof as _Proof, Ristretto255};

use pyo3::{exceptions::PyValueError, prelude::*};
use crate::helpers::implementor;

use std::borrow::Cow;

const SCALAR_SIZE: usize = 32;
const POINT_SIZE: usize = 32;

implementor!(
    BlindedInput,
    BlindedElement,
    Ristretto255,
    "invalid blinded group element",
    "A blinded OPRF input from a client to be passed into an `Evaluator`."
);

implementor!(
    EvaluatedElement,
    EvaluationElement,
    Ristretto255,
    "invalid blinded OPRF output",
    "A blinded output returned from the evaluator, which can be unblinded by a `Client`."
);

implementor!(
    Proof,
    _Proof,
    Ristretto255,
    "invalid proof element",
    "A proof returned from the server which can validate an `EvaluatedElement`."
);

/// A verifiable output returned from the server, consisting of the blinded output and proof, which
/// can be finalized by a `Client`.
#[pyclass]
pub struct VerifiableOutput {
    pub(crate) output: EvaluatedElement,

    pub(crate) proof: Proof
}

impl VerifiableOutput {
    pub(crate) fn new(message: EvaluatedElement, proof: Proof) -> Self {
        Self {
            output: message,
            proof: proof
        }
    }
}

#[pymethods]
impl VerifiableOutput {
    /// Serializes a `VerifiableOutput` into a `bytes` form to be able to be passed over-the-wire,
    /// including its proof and blinded output.
    fn serialize(&self) -> Cow<'_, [u8]> {
        Cow::Owned([self.proof._serialize(), self.output._serialize()].concat())
    }

    /// Deserializes a `VerifiableOutput` from `bytes`.
    ///
    /// This function may error if the input data is an invalid `VerifiableOutput` representation.
    #[staticmethod]
    fn deserialize(data: Vec<u8>) -> PyResult<Self> {
        if data.len() != SCALAR_SIZE * 2 + POINT_SIZE {
            return Err(PyValueError::new_err("invalid data"));
        }

        Ok(VerifiableOutput::new(
            EvaluatedElement::deserialize(&data[SCALAR_SIZE * 2..])?,
            Proof::deserialize(&data[..SCALAR_SIZE * 2])?
        ))
    }
}

#[pyclass]
pub struct VerifiableBatchOutput {
    pub(crate) output: Vec<EvaluatedElement>,

    pub(crate) proof: Proof
}

impl VerifiableBatchOutput {
    pub(crate) fn new(messages: Vec<EvaluatedElement>, proof: Proof) -> Self {
        Self {
            output: messages,
            proof: proof
        }
    }
}

#[pymethods]
impl VerifiableBatchOutput {
    /// Serializes a `VerifiableBatchOutput` into a `bytes` form to be able to be passed over-the-wire,
    /// including its proof and blinded output(s).
    fn serialize(&self) -> Cow<'_, [u8]> {
        let mut output = Vec::with_capacity(SCALAR_SIZE * 2 + POINT_SIZE * self.output.len());
        output.append(&mut self.proof._serialize());

        for element in self.output.iter() {
            output.append(&mut element._serialize());
        }

        Cow::Owned(output)
    }

    /// Deserializes a `VerifiableBatchOutput` from `bytes`.
    ///
    /// This function may error if the input data is an invalid `VerifiableBatchOutput`
    /// representation.
    #[staticmethod]
    fn deserialize(data: Vec<u8>) -> PyResult<Self> {
        if data.len() < SCALAR_SIZE * 2 + POINT_SIZE || (data.len() - SCALAR_SIZE * 2) % POINT_SIZE != 0 {
            return Err(PyValueError::new_err("invalid data"));
        }

        let proof = Proof::deserialize(&data[..SCALAR_SIZE * 2])
            .map_err(|_| PyValueError::new_err("could not deserialize proof"))?;

        let mut elements = Vec::with_capacity((data.len() - SCALAR_SIZE * 2) / POINT_SIZE);
        
        for chunk in data[SCALAR_SIZE * 2..].chunks(POINT_SIZE) {
            elements.push(EvaluatedElement::deserialize(chunk)?);
        }

        Ok(Self {
            output: elements,
            proof: proof
        })
    }
}

#[pyclass]
pub struct PublicKey {
    pub(crate) inner: <Ristretto255 as Group>::Elem
}

impl PublicKey {
    pub(crate) fn from_inner(inner: <Ristretto255 as Group>::Elem) -> Self {
        Self {
            inner: inner
        }
    }
}

#[pymethods]
impl PublicKey {
    /// Serializes a `PublicKey` into a `bytes` form to be transmitted over-the-wire.
    fn serialize(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Ristretto255::serialize_elem(self.inner).to_vec())
    }

    /// Deserializes raw `bytes` into a `PublicKey`.
    ///
    /// This function may error if the input is an invalid `PublicKey` representation.
    #[staticmethod]
    fn deserialize(raw: &[u8]) -> PyResult<Self> {
        Ok(Self {
            inner: Ristretto255::deserialize_elem(&raw)
                .map_err(|_| PyValueError::new_err("invalid public key"))?
        })
    }
}
