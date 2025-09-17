use alloc::string::String;
use alloc::vec::Vec;
use bls12_381_plus::G1Affine;
use rand_core::RngCore;
use zkryptium::bbsplus::bbs_device;
use zkryptium::bbsplus::ciphersuites::BbsCiphersuite;
use zkryptium::bbsplus::generators::Generators;
use zkryptium::utils::util::bbsplus_utils::{self, ScalarExt};

use crate::{device_state, BBSCiphersuite, BBSError};

/// Output of CommitUsk function
pub struct CommitUskOutput {
    pub issue_id: String,
    pub commitment: Vec<u8>,
    pub proof: Vec<u8>,
}

/// CommitUsk: Generate commitment to device secret key with proof
/// This function is executed on the device
pub fn commit_usk<R: RngCore>(
    rng: &mut R,
    usk: &[u8; 32],
    nonce_i: &[u8],
) -> Result<CommitUskOutput, BBSError> {
    // Create generators
    let generators = Generators::create::<BBSCiphersuite>(3, Some(BBSCiphersuite::API_ID_BLIND));

    // Convert usk to Scalar
    let usk_scalar = bbsplus_utils::hash_to_scalar::<BBSCiphersuite>(usk, b"BBS_USK_TO_SCALAR")
        .map_err(|_| BBSError::InvalidInput)?;

    // Use zkryptium's commit_usk implementation
    let (issue_id, commitment_with_proof, r) =
        bbs_device::commit_usk::<BBSCiphersuite, R>(rng, &generators, &usk_scalar, nonce_i)
            .map_err(|_| BBSError::CommitmentError)?;

    // Store r for later use in VP presentation (convert to bytes)
    let r_bytes = r.to_bytes_be();
    let mut r_array = [0u8; 32];
    r_array.copy_from_slice(&r_bytes);
    device_state::store_issuance_blind(issue_id.clone(), r_array);

    // Convert commitment and proof to bytes
    let commitment_bytes = G1Affine::from(commitment_with_proof.commitment)
        .to_compressed()
        .to_vec();
    let proof_bytes = G1Affine::from(commitment_with_proof.proof.commitment_proof)
        .to_compressed()
        .to_vec();

    Ok(CommitUskOutput {
        issue_id,
        commitment: commitment_bytes,
        proof: proof_bytes,
    })
}
