#[cfg(test)]
mod tests {
    use super::super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use zkryptium::schemes::algorithms::BBSplus;
    use alloc::vec;

    #[test]
    fn test_device_separated_vc_issuance() {
        // Setup
        let mut rng = StdRng::from_seed([1u8; 32]);
        let usk = [2u8; 32]; // Device secret key
        let nonce_i = b"issuer_nonce_123";
        
        // Step 1: Device generates commitment
        let commit_output = device_vc::commit_usk(&mut rng, &usk, nonce_i)
            .expect("Failed to generate commitment");
        
        assert!(!commit_output.issue_id.is_empty());
        assert!(!commit_output.commitment.is_empty());
        assert!(!commit_output.proof.is_empty());
        
        // Verify that r is stored in device state
        let stored_r = device_state::get_issuance_blind()
            .expect("Should have stored issuance blind");
        assert_eq!(stored_r.len(), 32);
        
        // Verify that issue_id is stored (don't check exact value since it's random)
        let stored_issue_id = device_state::get_issue_id()
            .expect("Should have stored issue_id");
        assert!(!stored_issue_id.is_empty());
        // The issue_id should be 64 hex characters (32 bytes from Scalar)
        assert_eq!(stored_issue_id.len(), 64);
    }

    #[test]
    fn test_device_separated_vp_presentation() {
        // Setup
        let mut rng = StdRng::from_seed([3u8; 32]);
        let usk = [4u8; 32]; // Device secret key
        
        // First, do VC issuance to store r
        let nonce_i = b"issuer_nonce_456";
        let _commit_output = device_vc::commit_usk(&mut rng, &usk, nonce_i)
            .expect("Failed to generate commitment");
        
        // Get the stored r for VP presentation
        let r = device_state::get_issuance_blind()
            .expect("Should have stored issuance blind");
        
        // Step 1: Device generates proof commitment
        let proof_commit = device_vp::commit_for_proof(&mut rng)
            .expect("Failed to generate proof commitment");
        
        assert_eq!(proof_commit.challenge_d.len(), 32);
        
        // Step 2: Simulate receiving challenge_c from client
        let challenge_c = b"client_challenge_789";
        
        // Step 3: Device responds with proof
        let (usk_hat, r_hat) = device_vp::respond_for_proof(&usk, &r, challenge_c)
            .expect("Failed to generate proof response");
        
        assert!(!usk_hat.is_empty());
        assert!(!r_hat.is_empty());
    }

    #[test]
    fn test_commitment_structure() {
        // This test verifies that our commitment creates valid outputs
        let mut rng = StdRng::from_seed([5u8; 32]);
        
        // Create secret messages (usk and r)
        let usk = vec![6u8; 32];
        let r = vec![7u8; 32];
        let secret_messages = vec![usk.clone(), r.clone()];
        
        // Generate commitment using zkryptium's API (as used in our implementation)
        let (commitment_with_proof, _blind_factor) = 
            zkryptium::schemes::generics::Commitment::<BBSplus<BBSCiphersuite>>::commit(
                &mut rng, 
                Some(&secret_messages)
            ).expect("Failed to create commitment");
        
        let commitment_bytes = commitment_with_proof.to_bytes();
        assert!(!commitment_bytes.is_empty());
        
        // Basic validation - the commitment should have a reasonable size
        assert!(commitment_bytes.len() > 48); // At least one G1 point
        assert!(commitment_bytes.len() < 1000); // Not too large
        
        // Test our device function produces output
        let usk_bytes = [6u8; 32];
        let nonce_i = b"test_nonce";
        let result = device_vc::commit_usk(&mut rng, &usk_bytes, nonce_i);
        assert!(result.is_ok());
        let output = result.unwrap();
        assert!(!output.commitment.is_empty());
    }

    #[test]
    fn test_full_device_flow() {
        // This test simulates the device-side operations
        let mut rng = StdRng::from_seed([8u8; 32]);
        
        // Device secret
        let usk = [9u8; 32];
        let nonce_i = b"issuer_nonce";
        
        // === VC Issuance Phase (Device side) ===
        
        // Device: Generate commitment
        let commit_output = device_vc::commit_usk(&mut rng, &usk, nonce_i)
            .expect("Failed to generate commitment");
        
        // Verify outputs
        assert!(!commit_output.issue_id.is_empty());
        assert!(!commit_output.commitment.is_empty());
        assert!(!commit_output.proof.is_empty());
        
        // === VP Presentation Phase (Device side) ===
        
        // Get stored r from issuance
        let r = device_state::get_issuance_blind()
            .expect("Should have stored issuance blind");
        
        // Device: Generate proof commitment
        let proof_commit = device_vp::commit_for_proof(&mut rng)
            .expect("Failed to generate proof commitment");
        
        // Client would generate challenge_c (simulated here)
        let challenge_c = b"verifier_challenge";
        
        // Device: Respond with proof
        let (usk_hat, r_hat) = device_vp::respond_for_proof(&usk, &r, challenge_c)
            .expect("Failed to generate proof response");
        
        // Basic validation
        assert_eq!(proof_commit.challenge_d.len(), 32);
        assert!(!usk_hat.is_empty());
        assert!(!r_hat.is_empty());
    }

    #[test]
    fn test_state_management() {
        // Test that state is properly managed between operations
        let mut rng = StdRng::from_seed([10u8; 32]);
        
        // Clear any existing state
        device_state::clear_issuance_blind();
        device_state::DeviceProofState::clear();
        
        // Generate commitment
        let usk = [11u8; 32];
        let nonce_i = b"nonce";
        let _commit_output = device_vc::commit_usk(&mut rng, &usk, nonce_i)
            .expect("Failed to generate commitment");
        
        // Check issuance blind is stored
        let r1 = device_state::get_issuance_blind()
            .expect("Should have issuance blind");
        
        // Generate proof commitment
        let _proof_commit = device_vp::commit_for_proof(&mut rng)
            .expect("Failed to generate proof commitment");
        
        // State should be stored
        // When we retrieve it, it should be consumed
        let state = device_state::DeviceProofState::retrieve()
            .expect("Should have proof state");
        assert_eq!(state.usk_tilde.len(), 32);
        assert_eq!(state.r_tilde.len(), 32);
        assert_eq!(state.challenge_d.len(), 32);
        
        // State should be consumed after retrieve
        let state2 = device_state::DeviceProofState::retrieve();
        assert!(state2.is_none(), "State should be consumed after retrieve");
        
        // Issuance blind should still be available
        let r2 = device_state::get_issuance_blind()
            .expect("Issuance blind should still be available");
        assert_eq!(r1, r2);
    }
}