macro_rules! implementor {
    (
        $struct:ident,
        $inner:ident,
        $error:expr,
        $comment:expr
    ) => {
        #[pyclass]
        #[doc = $comment]
        pub struct $struct {
            pub(crate) inner: $inner<Ristretto255>
        }

        impl $struct {
            pub(crate) fn from_inner(inner: $inner<Ristretto255>) -> Self {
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
                let deserialized = $inner::<Ristretto255>::deserialize(data)
                    .map_err(|_| PyValueError::new_err($error))?;

                Ok(Self { inner: deserialized })
            }
        }
    };
}

pub(crate) use implementor;
