use alloc::string::String;
use alloc::vec::Vec;

/// Device proof state stored temporarily in memory during VP presentation
pub struct DeviceProofState {
    pub usk_tilde: [u8; 32],
    pub r_tilde: [u8; 32],
    pub challenge_d: [u8; 32],
    pub h0_usk_tilde: Vec<u8>,  // Keep secret in device
    pub hc_r_tilde: Vec<u8>,     // Keep secret in device
}

/// Issuance blind values for VC issuance
pub struct IssuanceBlind {
    pub issue_id: String,
    pub r: [u8; 32],
}

// Memory-based temporary storage for proof state
static mut PROOF_STATE: Option<DeviceProofState> = None;

// Memory-based storage for issuance blind
// TODO: In production, support multiple issue_id/r pairs
static mut ISSUANCE_BLIND: Option<IssuanceBlind> = None;

impl DeviceProofState {
    /// Store proof state in memory
    pub fn store(state: DeviceProofState) {
        unsafe {
            PROOF_STATE = Some(state);
        }
    }

    /// Retrieve and consume proof state from memory
    pub fn retrieve() -> Option<DeviceProofState> {
        unsafe { PROOF_STATE.take() }
    }

    /// Clear proof state from memory
    pub fn clear() {
        unsafe {
            PROOF_STATE = None;
        }
    }
}

/// Store issuance blind values
pub fn store_issuance_blind(issue_id: String, r: [u8; 32]) {
    unsafe {
        ISSUANCE_BLIND = Some(IssuanceBlind { issue_id, r });
    }
}

/// Get stored r value for the current issuance
pub fn get_issuance_blind() -> Option<[u8; 32]> {
    unsafe { ISSUANCE_BLIND.as_ref().map(|ib| ib.r) }
}

/// Get stored issue_id
pub fn get_issue_id() -> Option<String> {
    unsafe { ISSUANCE_BLIND.as_ref().map(|ib| ib.issue_id.clone()) }
}

/// Clear issuance blind values
pub fn clear_issuance_blind() {
    unsafe {
        ISSUANCE_BLIND = None;
    }
}