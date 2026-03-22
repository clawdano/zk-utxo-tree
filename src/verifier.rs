//! Minimal Verifier - depends only on BLS12-381 primitives + basic arithmetic
//! 
//! This can be ported to any environment with:
//! - BLS12-381 G1/G2 curve operations
//! - BLS12-381 pairing
//! - Field arithmetic (Fr)
//! 
//! The verifier does NOT need to know about Poseidon/hashing internals -
//! those are encoded in the verification key.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine, G1Projective};
use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
use ark_ff::Zero;
use ark_groth16::{VerifyingKey, Proof};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use ark_std::vec::Vec;

/// Minimal verification key - only BLS12-381 group elements
#[derive(Clone)]
pub struct MinimalVerifyingKey {
    /// α in G1
    pub alpha_g1: G1Affine,
    /// β in G2
    pub beta_g2: G2Affine,
    /// γ in G2
    pub gamma_g2: G2Affine,
    /// δ in G2
    pub delta_g2: G2Affine,
    /// γ^{-1} * (β * a_i + α * b_i + c_i) for public inputs
    pub gamma_abc_g1: Vec<G1Affine>,
}

impl MinimalVerifyingKey {
    pub fn from_arkworks(vk: &VerifyingKey<Bls12_381>) -> Self {
        Self {
            alpha_g1: vk.alpha_g1,
            beta_g2: vk.beta_g2,
            gamma_g2: vk.gamma_g2,
            delta_g2: vk.delta_g2,
            gamma_abc_g1: vk.gamma_abc_g1.clone(),
        }
    }
    
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.alpha_g1.serialize_compressed(&mut bytes).unwrap();
        self.beta_g2.serialize_compressed(&mut bytes).unwrap();
        self.gamma_g2.serialize_compressed(&mut bytes).unwrap();
        self.delta_g2.serialize_compressed(&mut bytes).unwrap();
        
        let num_ic = self.gamma_abc_g1.len() as u32;
        bytes.extend_from_slice(&num_ic.to_le_bytes());
        for ic in &self.gamma_abc_g1 {
            ic.serialize_compressed(&mut bytes).unwrap();
        }
        bytes
    }
    
    pub fn deserialize(bytes: &[u8]) -> Self {
        let mut cursor = std::io::Cursor::new(bytes);
        let alpha_g1 = G1Affine::deserialize_compressed(&mut cursor).unwrap();
        let beta_g2 = G2Affine::deserialize_compressed(&mut cursor).unwrap();
        let gamma_g2 = G2Affine::deserialize_compressed(&mut cursor).unwrap();
        let delta_g2 = G2Affine::deserialize_compressed(&mut cursor).unwrap();
        
        let mut len_bytes = [0u8; 4];
        std::io::Read::read_exact(&mut cursor, &mut len_bytes).unwrap();
        let num_ic = u32::from_le_bytes(len_bytes) as usize;
        
        let mut gamma_abc_g1 = Vec::with_capacity(num_ic);
        for _ in 0..num_ic {
            gamma_abc_g1.push(G1Affine::deserialize_compressed(&mut cursor).unwrap());
        }
        
        Self { alpha_g1, beta_g2, gamma_g2, delta_g2, gamma_abc_g1 }
    }
}

/// Minimal proof - only BLS12-381 group elements
#[derive(Clone)]
pub struct MinimalProof {
    pub a: G1Affine,  // π_A in G1
    pub b: G2Affine,  // π_B in G2
    pub c: G1Affine,  // π_C in G1
}

impl MinimalProof {
    pub fn from_arkworks(proof: &Proof<Bls12_381>) -> Self {
        Self {
            a: proof.a,
            b: proof.b,
            c: proof.c,
        }
    }
    
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.a.serialize_compressed(&mut bytes).unwrap();
        self.b.serialize_compressed(&mut bytes).unwrap();
        self.c.serialize_compressed(&mut bytes).unwrap();
        bytes
    }
    
    pub fn deserialize(bytes: &[u8]) -> Self {
        let mut cursor = std::io::Cursor::new(bytes);
        let a = G1Affine::deserialize_compressed(&mut cursor).unwrap();
        let b = G2Affine::deserialize_compressed(&mut cursor).unwrap();
        let c = G1Affine::deserialize_compressed(&mut cursor).unwrap();
        Self { a, b, c }
    }
}

/// The Groth16 verification equation (standalone, no arkworks dependency needed at runtime)
/// 
/// Verifies: e(A, B) = e(α, β) · e(L, γ) · e(C, δ)
/// 
/// Where L = Σ(public_input_i * gamma_abc_g1[i+1]) + gamma_abc_g1[0]
/// 
/// Dependencies:
/// - BLS12-381 G1 scalar multiplication
/// - BLS12-381 G1 addition
/// - BLS12-381 pairing (4 pairings, can be batched)
/// - Field arithmetic for public inputs
pub fn verify_groth16(
    vk: &MinimalVerifyingKey,
    public_inputs: &[Fr],
    proof: &MinimalProof,
) -> bool {
    // Validate input count matches vk
    if public_inputs.len() + 1 != vk.gamma_abc_g1.len() {
        return false;
    }
    
    // Compute L = gamma_abc_g1[0] + Σ(public_input[i] * gamma_abc_g1[i+1])
    // This is a multi-scalar multiplication (MSM)
    let l: G1Projective = {
        let bases: Vec<G1Affine> = vk.gamma_abc_g1[1..].to_vec();
        let scalars: Vec<Fr> = public_inputs.to_vec();
        
        let msm_result = G1Projective::msm(&bases, &scalars).unwrap();
        msm_result + vk.gamma_abc_g1[0]
    };
    
    // Groth16 verification: check pairing equation
    // e(A, B) = e(α, β) · e(L, γ) · e(C, δ)
    // 
    // Equivalent to checking:
    // e(A, B) · e(-α, β) · e(-L, γ) · e(-C, δ) = 1
    // 
    // Or using miller loop batching:
    // e(A, B) · e(α, -β) · e(L, -γ) · e(C, -δ) = 1
    
    let neg_alpha = -vk.alpha_g1;
    let neg_l = -l.into_affine();
    let neg_c = -proof.c;
    
    // Prepare points for multi-pairing
    let g1_points = [
        proof.a,
        neg_alpha,
        neg_l,
        neg_c,
    ];
    
    let g2_points = [
        proof.b,
        vk.beta_g2,
        vk.gamma_g2,
        vk.delta_g2,
    ];
    
    // Multi-pairing check
    let result = Bls12_381::multi_pairing(g1_points, g2_points);
    
    result.is_zero()
}

/// Simplified interface: verify from serialized inputs
pub fn verify_from_bytes(
    vk_bytes: &[u8],
    public_input_bytes: &[u8],  // Concatenated Fr elements
    proof_bytes: &[u8],
) -> bool {
    let vk = MinimalVerifyingKey::deserialize(vk_bytes);
    let proof = MinimalProof::deserialize(proof_bytes);
    
    // Parse public inputs
    let fr_size = 32; // BLS12-381 Fr is 32 bytes
    let num_inputs = public_input_bytes.len() / fr_size;
    let mut public_inputs = Vec::with_capacity(num_inputs);
    for i in 0..num_inputs {
        let start = i * fr_size;
        let bytes = &public_input_bytes[start..start + fr_size];
        let fr = Fr::deserialize_compressed(bytes).unwrap();
        public_inputs.push(fr);
    }
    
    verify_groth16(&vk, &public_inputs, &proof)
}
