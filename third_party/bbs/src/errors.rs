#[derive(Debug, PartialEq)]
pub enum BBSError {
    InvalidInput,
    CommitmentError,
    SignatureError,
    HashError,
    NoStoredState,
    ProofGenerationError,
}
