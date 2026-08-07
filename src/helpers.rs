use pyo3::exceptions::PyValueError;
use pyo3::PyErr;
use voprf::Error;

macro_rules! implementor {
    (
        $struct:ident,
        $inner:ident,
        $generic:ident,
        $error:expr,
        $comment:expr
    ) => {
        #[pyclass]
        #[doc = $comment]
        pub struct $struct {
            pub(crate) inner: $inner<$generic>
        }

        impl $struct {
            pub(crate) fn from_inner(inner: $inner<$generic>) -> Self {
                Self { inner }
            }
        }

        impl $struct {
            fn _serialize(&self) -> Vec<u8> {
                self.inner.serialize().to_vec()
            }
        }

        #[pymethods]
        impl $struct {
            #[doc = "Serializing a(n)"]
            #[doc = concat!("`", stringify!($struct), "`")]
            #[doc = "into `bytes` to be able to be passed over-the-wire, which can be deserialized back."]
            fn serialize(&self) -> Cow<'_, [u8]> {
                Cow::Owned(self._serialize())
            }

            #[doc = "Deserializing a(n)"]
            #[doc = concat!("`", stringify!($struct), "`")]
            #[doc = "from `bytes`."]
            #[staticmethod]
            fn deserialize(data: &[u8]) -> PyResult<Self> {
                let deserialized = $inner::<$generic>::deserialize(data)
                    .map_err(|_| PyValueError::new_err($error))?;

                Ok(Self { inner: deserialized })
            }
        }
    };
}

pub(crate) use implementor;

pub(crate) fn map_error(err: Error) -> PyErr {
    match err {
        Error::Batch => PyValueError::new_err("invalid element in messages"),
        Error::ProofVerification => PyValueError::new_err("could not verify proof"),
        Error::DeriveKeyPair => PyValueError::new_err("`seed` and `info` combined must be shorter than 2^16 - 4"),
        Error::Protocol => PyValueError::new_err("key generation could not be completed"),
        Error::Deserialization => PyValueError::new_err("failed to deserialize client"),
        _ => PyValueError::new_err(format!("error: {:?}", err))
    }
}
