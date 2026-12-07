use crate::MlKemParameters;

/// Bouncy Castle's `MLKemKeyGenerationParameters` without the random source, which the generator
/// takes when it is constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlKemKeyGenerationParams {
    params: MlKemParameters,
}

impl MlKemKeyGenerationParams {
    /// Wraps the parameter set. Constant time.
    pub fn new(params: MlKemParameters) -> Self {
        Self { params }
    }

    /// The parameter set. Constant time.
    pub fn params(&self) -> MlKemParameters {
        self.params
    }
}
