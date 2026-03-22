//! ZK UTxO Tree: Prove two Merkle roots derive from the same UTxO set
//! 
//! Implements Groth16 over BLS12-381 with Poseidon hashing.
//! The verifier only depends on BLS12-381 primitives + basic arithmetic.

use ark_bls12_381::Fr;
use ark_serialize::CanonicalSerialize;
use zk_utxo_tree::{
    UtxOWitness, 
    setup, prove, verify, compute_roots,
    MinimalVerifyingKey, MinimalProof, verify_groth16,
};
use std::time::Instant;

fn main() {
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║     ZK UTxO Tree: Dual Merkle Root Equivalence Proof             ║");
    println!("║     Groth16 over BLS12-381 with Poseidon hashing                 ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    // Test with different UTxO set sizes
    for &num_utxos in &[2, 4, 8] {
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        println!("Testing with {} UTxOs", num_utxos);
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
        
        // Generate test UTxOs
        let utxos: Vec<UtxOWitness<Fr>> = (0..num_utxos)
            .map(|i| UtxOWitness {
                tx_id: vec![
                    Fr::from((i * 4 + 1) as u64),
                    Fr::from((i * 4 + 2) as u64),
                    Fr::from((i * 4 + 3) as u64),
                    Fr::from((i * 4 + 4) as u64),
                ],
                index: Fr::from((i % 10) as u64),
                address: vec![Fr::from((100 + i) as u64); 8],
                lovelace: Fr::from(1_000_000u64 + (i as u64 * 100_000)),
            })
            .collect();
        
        // Compute roots (what we're proving equivalence of)
        let (root_a, root_b) = compute_roots(&utxos);
        println!("Merkle roots computed:");
        println!("  Root A (original order):     {:?}", root_a);
        println!("  Root B (address-prepended):  {:?}", root_b);
        println!();
        
        // Trusted setup
        println!("⏳ Running trusted setup...");
        let setup_start = Instant::now();
        let (pk, vk) = setup(num_utxos);
        let setup_time = setup_start.elapsed();
        
        // Get key sizes
        let mut pk_bytes = Vec::new();
        pk.serialize_compressed(&mut pk_bytes).unwrap();
        let mut vk_bytes = Vec::new();
        vk.serialize_compressed(&mut vk_bytes).unwrap();
        
        println!("   Setup time:        {:?}", setup_time);
        println!("   Proving key size:  {} bytes", pk_bytes.len());
        println!("   Verifying key size: {} bytes", vk_bytes.len());
        println!();
        
        // Generate proof
        println!("⏳ Generating proof...");
        let prove_start = Instant::now();
        let bundle = prove(&pk, utxos);
        let prove_time = prove_start.elapsed();
        
        let mut proof_bytes = Vec::new();
        bundle.proof.serialize_compressed(&mut proof_bytes).unwrap();
        
        println!("   Prove time:  {:?}", prove_time);
        println!("   Proof size:  {} bytes", proof_bytes.len());
        println!();
        
        // Verify with arkworks
        println!("⏳ Verifying proof (arkworks)...");
        let verify_start = Instant::now();
        let valid = verify(&vk, &bundle);
        let verify_time = verify_start.elapsed();
        
        println!("   Verify time: {:?}", verify_time);
        if valid {
            println!("   ✓ Proof VALID (arkworks verifier)");
        } else {
            println!("   ✗ Proof INVALID");
        }
        
        // Verify with minimal verifier
        println!();
        println!("⏳ Verifying proof (minimal BLS12-381 verifier)...");
        let minimal_vk = MinimalVerifyingKey::from_arkworks(&vk);
        let minimal_proof = MinimalProof::from_arkworks(&bundle.proof);
        
        let verify_start2 = Instant::now();
        let valid2 = verify_groth16(&minimal_vk, &bundle.public_inputs, &minimal_proof);
        let verify_time2 = verify_start2.elapsed();
        
        println!("   Verify time: {:?}", verify_time2);
        if valid2 {
            println!("   ✓ Proof VALID (minimal verifier)");
        } else {
            println!("   ✗ Proof INVALID");
        }
        println!();
    }
    
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("Verifier Dependencies (runtime):");
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("  ✓ BLS12-381 G1 curve operations (add, scalar mul, MSM)");
    println!("  ✓ BLS12-381 G2 curve operations (for vk elements)");
    println!("  ✓ BLS12-381 pairing (4 pairings, batchable)");
    println!("  ✓ Fr field arithmetic (for public input combination)");
    println!();
    println!("  ✗ NO Poseidon hash dependency");
    println!("  ✗ NO circuit knowledge required");
    println!("  ✗ NO UTxO structure knowledge required");
    println!();
    println!("The verification key encodes the circuit (including Poseidon).");
    println!("The verifier just performs curve/pairing operations.");
}
