//! Prover: Generates Groth16 proofs over BLS12-381

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, Proof, prepare_verifying_key, PreparedVerifyingKey};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use ark_std::rand::{rngs::StdRng, SeedableRng};
use ark_snark::SNARK;

use crate::circuit::{DualMerkleTreeCircuit, UtxOWitness, poseidon_config, compute_merkle_root_native};

/// Serializable proof bundle
#[derive(Clone)]
pub struct ProofBundle {
    pub proof: Proof<Bls12_381>,
    pub public_inputs: Vec<Fr>,
}

impl ProofBundle {
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.proof.serialize_compressed(&mut bytes).unwrap();
        let num_inputs = self.public_inputs.len() as u32;
        bytes.extend_from_slice(&num_inputs.to_le_bytes());
        for input in &self.public_inputs {
            input.serialize_compressed(&mut bytes).unwrap();
        }
        bytes
    }
    
    pub fn deserialize(bytes: &[u8]) -> Self {
        let mut cursor = std::io::Cursor::new(bytes);
        let proof = Proof::deserialize_compressed(&mut cursor).unwrap();
        let mut len_bytes = [0u8; 4];
        std::io::Read::read_exact(&mut cursor, &mut len_bytes).unwrap();
        let num_inputs = u32::from_le_bytes(len_bytes) as usize;
        let mut public_inputs = Vec::with_capacity(num_inputs);
        for _ in 0..num_inputs {
            public_inputs.push(Fr::deserialize_compressed(&mut cursor).unwrap());
        }
        Self { proof, public_inputs }
    }
}

/// Generate proving and verifying keys (trusted setup)
pub fn setup(num_utxos: usize) -> (ProvingKey<Bls12_381>, VerifyingKey<Bls12_381>) {
    let config = poseidon_config::<Fr>();
    let circuit = DualMerkleTreeCircuit::empty(config, num_utxos);
    
    let mut rng = StdRng::seed_from_u64(0); // Deterministic for demo; use proper randomness in production
    
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng)
        .expect("Setup failed");
    
    (pk, vk)
}

/// Compute Merkle roots from UTxO data (native, outside circuit)
pub fn compute_roots(utxos: &[UtxOWitness<Fr>]) -> (Fr, Fr) {
    let config = poseidon_config::<Fr>();
    
    // Fr implements Absorb
    let root_a = compute_merkle_root_native(&config, utxos, false);
    let root_b = compute_merkle_root_native(&config, utxos, true);
    
    (root_a, root_b)
}

/// Generate a proof
pub fn prove(
    pk: &ProvingKey<Bls12_381>,
    utxos: Vec<UtxOWitness<Fr>>,
) -> ProofBundle {
    let config = poseidon_config::<Fr>();
    
    // Compute expected roots
    let (root_a, root_b) = compute_roots(&utxos);
    
    // Build circuit
    let circuit = DualMerkleTreeCircuit::new(config, utxos, root_a, root_b);
    
    // Generate proof
    let mut rng = StdRng::seed_from_u64(42);
    let proof = Groth16::<Bls12_381>::prove(pk, circuit, &mut rng)
        .expect("Proving failed");
    
    ProofBundle {
        proof,
        public_inputs: vec![root_a, root_b],
    }
}

/// Verify a proof
pub fn verify(
    vk: &VerifyingKey<Bls12_381>,
    bundle: &ProofBundle,
) -> bool {
    let pvk = prepare_verifying_key(vk);
    verify_with_prepared_vk(&pvk, bundle)
}

/// Verify with prepared verification key (more efficient for repeated verification)
pub fn verify_with_prepared_vk(
    pvk: &PreparedVerifyingKey<Bls12_381>,
    bundle: &ProofBundle,
) -> bool {
    Groth16::<Bls12_381>::verify_with_processed_vk(pvk, &bundle.public_inputs, &bundle.proof)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_prove_and_verify() {
        // Small test case
        let utxos = vec![
            UtxOWitness {
                tx_id: vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64), Fr::from(4u64)],
                index: Fr::from(0u64),
                address: vec![Fr::from(100u64); 8],
                lovelace: Fr::from(1_000_000u64),
            },
            UtxOWitness {
                tx_id: vec![Fr::from(5u64), Fr::from(6u64), Fr::from(7u64), Fr::from(8u64)],
                index: Fr::from(1u64),
                address: vec![Fr::from(200u64); 8],
                lovelace: Fr::from(2_000_000u64),
            },
        ];
        
        println!("Running trusted setup...");
        let (pk, vk) = setup(2);
        
        println!("Generating proof...");
        let bundle = prove(&pk, utxos);
        
        println!("Public inputs (roots):");
        println!("  Root A: {:?}", bundle.public_inputs[0]);
        println!("  Root B: {:?}", bundle.public_inputs[1]);
        
        println!("Verifying proof...");
        let valid = verify(&vk, &bundle);
        
        assert!(valid, "Proof verification failed!");
        println!("✓ Proof verified successfully");
    }
}
