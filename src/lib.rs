//! ZK UTxO Tree Library
//! 
//! Proves that two Merkle roots derive from the same UTxO set.
//! Uses Groth16 over BLS12-381 with Poseidon hashing.

pub mod circuit;
pub mod prover;
pub mod verifier;

// Re-export key types
pub use circuit::{DualMerkleTreeCircuit, UtxOWitness, poseidon_config};
pub use prover::{setup, prove, verify, compute_roots, ProofBundle};
pub use verifier::{MinimalVerifyingKey, MinimalProof, verify_groth16, verify_from_bytes};
