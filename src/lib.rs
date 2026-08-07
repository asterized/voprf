use pyo3::prelude::*;

pub mod ristretto;
pub mod p384;
pub mod helpers;

#[pymodule]
mod voprf {
    #[pymodule_export]
    use crate::ristretto::_ristretto;

    #[pymodule_export]
    use crate::p384::_p384;
}
