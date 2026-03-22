//! ZK Circuit: Proves two Merkle roots derive from the same UTxO set
//! 
//! Public inputs: [root_a, root_b] (field elements)
//! Private witness: UTxO data + Merkle paths

use ark_ff::PrimeField;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_r1cs_std::{
    prelude::*,
    fields::fp::FpVar,
};
use ark_crypto_primitives::sponge::{
    poseidon::{PoseidonConfig, PoseidonSponge},
    CryptographicSponge,
    Absorb,
    constraints::CryptographicSpongeVar,
};
use ark_std::vec::Vec;

/// Configuration for Poseidon hash (BLS12-381 scalar field)
/// Using standard parameters for security
pub fn poseidon_config<F: PrimeField>() -> PoseidonConfig<F> {
    // Get ark and mds matrices
    let (ark, mds) = ark_crypto_primitives::sponge::poseidon::find_poseidon_ark_and_mds::<F>(
        255,  // prime bits
        2,    // rate
        8,    // full rounds
        56,   // partial rounds
        0,    // skip matrices
    );
    
    // Build the config
    PoseidonConfig {
        full_rounds: 8,
        partial_rounds: 56,
        alpha: 5,  // x^5 is common for BLS12-381
        ark,
        mds,
        rate: 2,
        capacity: 1,
    }
}

/// Simplified UTxO representation for the circuit
#[derive(Clone)]
pub struct UtxOWitness<F: PrimeField> {
    /// Transaction ID (32 bytes as field elements)
    pub tx_id: Vec<F>,
    /// Output index
    pub index: F,
    /// Address (57 bytes as field elements) 
    pub address: Vec<F>,
    /// Lovelace amount
    pub lovelace: F,
}

impl<F: PrimeField> UtxOWitness<F> {
    /// Pack UTxO as field elements (original order)
    pub fn to_original_order(&self) -> Vec<F> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.tx_id);
        out.push(self.index);
        out.extend_from_slice(&self.address);
        out.push(self.lovelace);
        out
    }

    /// Pack UTxO as field elements (address-prepended order)
    pub fn to_address_prepended(&self) -> Vec<F> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.tx_id);
        out.push(self.index);
        out.push(self.lovelace);
        out
    }
}

/// The main circuit proving both Merkle roots derive from same data
#[derive(Clone)]
pub struct DualMerkleTreeCircuit<F: PrimeField> {
    /// Poseidon configuration
    pub poseidon_config: PoseidonConfig<F>,
    
    /// Private: The UTxO witnesses
    pub utxos: Vec<UtxOWitness<F>>,
    
    /// Public: Expected root of tree A (original order)
    pub expected_root_a: Option<F>,
    
    /// Public: Expected root of tree B (address-prepended)
    pub expected_root_b: Option<F>,
}

impl<F: PrimeField> DualMerkleTreeCircuit<F> {
    pub fn new(
        poseidon_config: PoseidonConfig<F>,
        utxos: Vec<UtxOWitness<F>>,
        expected_root_a: F,
        expected_root_b: F,
    ) -> Self {
        Self {
            poseidon_config,
            utxos,
            expected_root_a: Some(expected_root_a),
            expected_root_b: Some(expected_root_b),
        }
    }
    
    /// Create empty circuit for setup (trusted setup phase)
    pub fn empty(poseidon_config: PoseidonConfig<F>, num_utxos: usize) -> Self {
        let dummy_utxo = UtxOWitness {
            tx_id: vec![F::zero(); 4],      // 32 bytes = 4 field elements
            index: F::zero(),
            address: vec![F::zero(); 8],    // 57 bytes ≈ 8 field elements
            lovelace: F::zero(),
        };
        Self {
            poseidon_config,
            utxos: vec![dummy_utxo; num_utxos],
            expected_root_a: None,
            expected_root_b: None,
        }
    }
}

impl<F: PrimeField> ConstraintSynthesizer<F> for DualMerkleTreeCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        // Allocate public inputs (the two Merkle roots)
        let root_a_var = FpVar::new_input(cs.clone(), || {
            self.expected_root_a.ok_or(SynthesisError::AssignmentMissing)
        })?;
        
        let root_b_var = FpVar::new_input(cs.clone(), || {
            self.expected_root_b.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // Allocate private witnesses (UTxO data)
        let mut utxo_vars = Vec::new();
        for utxo in &self.utxos {
            let tx_id_vars: Vec<FpVar<F>> = utxo.tx_id
                .iter()
                .map(|x| FpVar::new_witness(cs.clone(), || Ok(*x)))
                .collect::<Result<_, _>>()?;
            
            let index_var = FpVar::new_witness(cs.clone(), || Ok(utxo.index))?;
            
            let address_vars: Vec<FpVar<F>> = utxo.address
                .iter()
                .map(|x| FpVar::new_witness(cs.clone(), || Ok(*x)))
                .collect::<Result<_, _>>()?;
            
            let lovelace_var = FpVar::new_witness(cs.clone(), || Ok(utxo.lovelace))?;
            
            utxo_vars.push((tx_id_vars, index_var, address_vars, lovelace_var));
        }

        // Hash each UTxO in both orderings
        let mut leaves_a = Vec::new();
        let mut leaves_b = Vec::new();
        
        for (tx_id, index, address, lovelace) in &utxo_vars {
            // Original order: tx_id || index || address || lovelace
            let mut original = Vec::new();
            original.extend(tx_id.clone());
            original.push(index.clone());
            original.extend(address.clone());
            original.push(lovelace.clone());
            leaves_a.push(poseidon_hash_var(cs.clone(), &self.poseidon_config, &original)?);
            
            // Address-prepended: address || tx_id || index || lovelace
            let mut prepended = Vec::new();
            prepended.extend(address.clone());
            prepended.extend(tx_id.clone());
            prepended.push(index.clone());
            prepended.push(lovelace.clone());
            leaves_b.push(poseidon_hash_var(cs.clone(), &self.poseidon_config, &prepended)?);
        }

        // Build Merkle trees and get roots
        let computed_root_a = build_merkle_tree_var(cs.clone(), &self.poseidon_config, leaves_a)?;
        let computed_root_b = build_merkle_tree_var(cs.clone(), &self.poseidon_config, leaves_b)?;

        // Constrain: computed roots must equal public input roots
        computed_root_a.enforce_equal(&root_a_var)?;
        computed_root_b.enforce_equal(&root_b_var)?;

        Ok(())
    }
}

/// Poseidon hash in-circuit
fn poseidon_hash_var<F: PrimeField>(
    cs: ConstraintSystemRef<F>,
    config: &PoseidonConfig<F>,
    inputs: &[FpVar<F>],
) -> Result<FpVar<F>, SynthesisError> {
    use ark_crypto_primitives::sponge::poseidon::constraints::PoseidonSpongeVar;
    
    let mut sponge = PoseidonSpongeVar::new(cs, config);
    sponge.absorb(&inputs)?;
    let output = sponge.squeeze_field_elements(1)?;
    Ok(output[0].clone())
}

/// Build Merkle tree in-circuit, returns root
fn build_merkle_tree_var<F: PrimeField>(
    cs: ConstraintSystemRef<F>,
    config: &PoseidonConfig<F>,
    mut leaves: Vec<FpVar<F>>,
) -> Result<FpVar<F>, SynthesisError> {
    if leaves.is_empty() {
        return Ok(FpVar::zero());
    }
    
    // Pad to power of 2
    let target_len = leaves.len().next_power_of_two();
    while leaves.len() < target_len {
        leaves.push(FpVar::zero());
    }
    
    // Build tree bottom-up
    while leaves.len() > 1 {
        let mut next_level = Vec::new();
        for chunk in leaves.chunks(2) {
            let hash = poseidon_hash_var(cs.clone(), config, &[chunk[0].clone(), chunk[1].clone()])?;
            next_level.push(hash);
        }
        leaves = next_level;
    }
    
    Ok(leaves[0].clone())
}

/// Compute Merkle root natively (outside circuit)
pub fn compute_merkle_root_native<F: PrimeField + Absorb>(
    config: &PoseidonConfig<F>,
    utxos: &[UtxOWitness<F>],
    address_prepended: bool,
) -> F {
    let mut leaves: Vec<F> = utxos.iter().map(|u| {
        let data = if address_prepended {
            u.to_address_prepended()
        } else {
            u.to_original_order()
        };
        let mut sponge = PoseidonSponge::new(config);
        sponge.absorb(&data.as_slice());
        sponge.squeeze_field_elements(1)[0]
    }).collect();
    
    // Pad to power of 2
    let target = leaves.len().next_power_of_two();
    while leaves.len() < target {
        leaves.push(F::zero());
    }
    
    while leaves.len() > 1 {
        let mut next = Vec::new();
        for chunk in leaves.chunks(2) {
            let mut sponge = PoseidonSponge::new(config);
            let pair = vec![chunk[0], chunk[1]];
            sponge.absorb(&pair.as_slice());
            next.push(sponge.squeeze_field_elements(1)[0]);
        }
        leaves = next;
    }
    
    leaves[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use ark_relations::r1cs::ConstraintSystem;
    
    #[test]
    fn test_circuit_satisfiability() {
        let config = poseidon_config::<Fr>();
        
        // Create small test case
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
        
        // Compute expected roots (outside circuit for testing)
        let root_a = compute_merkle_root_native(&config, &utxos, false);
        let root_b = compute_merkle_root_native(&config, &utxos, true);
        
        let circuit = DualMerkleTreeCircuit::new(config, utxos, root_a, root_b);
        
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        
        assert!(cs.is_satisfied().unwrap());
        println!("Constraints: {}", cs.num_constraints());
    }
}
