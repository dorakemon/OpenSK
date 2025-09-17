use alloc::vec::Vec;
use bls12_381_plus::G1Affine;
use rand_core::RngCore;
use zkryptium::bbsplus::bbs_proof_device;
use zkryptium::bbsplus::ciphersuites::BbsCiphersuite;
use zkryptium::utils::util::bbsplus_utils::{self, ScalarExt};

use crate::device_state::DeviceProofState;
use crate::{BBSCiphersuite, BBSError};

/// Output of CommitForProof function
pub struct ProofCommitOutput {
    pub challenge_d: [u8; 32],
    pub h0_usk_tilde: Vec<u8>, // h_0^{\widetilde{usk}}
    pub hc_r_tilde: Vec<u8>,   // h_c^{\widetilde{r}}
}

/// CommitForProof: Generate random values and commitments for proof
/// This function is executed on the device
pub fn commit_for_proof<R: RngCore>(rng: &mut R) -> Result<ProofCommitOutput, BBSError> {
    // Create generators
    let generators = Generators::create::<BBSCiphersuite>(3, Some(BBSCiphersuite::API_ID_BLIND));

    // Use zkryptium's commit_for_proof implementation
    let commit_output = bbs_proof_device::commit_for_proof::<BBSCiphersuite, R>(rng, &generators)
        .map_err(|_| BBSError::CommitmentError)?;

    // Convert scalars to bytes for storage
    let usk_tilde_bytes = commit_output.usk_tilde.to_bytes_be();
    let r_tilde_bytes = commit_output.r_tilde.to_bytes_be();
    let challenge_d_bytes = commit_output.challenge_d.to_bytes_be();

    let mut usk_tilde = [0u8; 32];
    let mut r_tilde = [0u8; 32];
    let mut challenge_d = [0u8; 32];
    usk_tilde.copy_from_slice(&usk_tilde_bytes);
    r_tilde.copy_from_slice(&r_tilde_bytes);
    challenge_d.copy_from_slice(&challenge_d_bytes);

    // Convert G1Projective to bytes for output and storage
    let h0_usk_tilde_bytes = G1Affine::from(commit_output.h0_usk_tilde)
        .to_compressed()
        .to_vec();
    let hc_r_tilde_bytes = G1Affine::from(commit_output.hc_r_tilde)
        .to_compressed()
        .to_vec();

    // Store state for later use in respond_for_proof
    // Device stores (ũsk, r̃, challenge_D) internally
    DeviceProofState::store(DeviceProofState {
        usk_tilde,
        r_tilde,
        challenge_d,
        h0_usk_tilde: h0_usk_tilde_bytes.clone(),
        hc_r_tilde: hc_r_tilde_bytes.clone(),
    });

    // Return (challenge_D, h_0^ũsk, h_c^r̃) to client
    Ok(ProofCommitOutput {
        challenge_d,
        h0_usk_tilde: h0_usk_tilde_bytes,
        hc_r_tilde: hc_r_tilde_bytes,
    })
}

/// RespondForProof: Compute response values for zero-knowledge proof
/// This function is executed on the device
pub fn respond_for_proof(
    usk: &[u8; 32],
    r: &[u8; 32],
    challenge_c: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), BBSError> {
    // Retrieve stored state
    let state = DeviceProofState::retrieve().ok_or(BBSError::NoStoredState)?;

    // Convert secrets to scalars
    let usk_scalar = bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(usk, b"BBS_USK_TO_SCALAR")
        .map_err(|_| BBSError::InvalidInput)?;
    let r_scalar = bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(r, b"BBS_R_TO_SCALAR")
        .map_err(|_| BBSError::InvalidInput)?;

    // Convert stored state back to scalars
    let usk_tilde_scalar = bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(
        &state.usk_tilde,
        b"BBS_USK_TILDE_TO_SCALAR",
    )
    .map_err(|_| BBSError::InvalidInput)?;
    let r_tilde_scalar =
        bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(&state.r_tilde, b"BBS_R_TILDE_TO_SCALAR")
            .map_err(|_| BBSError::InvalidInput)?;
    let challenge_d_scalar = bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(
        &state.challenge_d,
        b"BBS_CHALLENGE_D_TO_SCALAR",
    )
    .map_err(|_| BBSError::InvalidInput)?;

    // Convert challenge_c to scalar
    let challenge_c_scalar =
        bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(challenge_c, b"BBS_CHALLENGE_C_TO_SCALAR")
            .map_err(|_| BBSError::HashError)?;

    // Use zkryptium's respond_for_proof implementation
    let (usk_hat, r_hat) = bbs_proof_device::respond_for_proof::<BBSCiphersuite>(
        &usk_scalar,
        &r_scalar,
        &usk_tilde_scalar,
        &r_tilde_scalar,
        &challenge_d_scalar,
        &challenge_c_scalar,
    )
    .map_err(|_| BBSError::ProofGenerationError)?;

    // Convert to bytes
    let usk_hat_bytes = usk_hat.to_bytes_be().to_vec();
    let r_hat_bytes = r_hat.to_bytes_be().to_vec();

    Ok((usk_hat_bytes, r_hat_bytes))
}
