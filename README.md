# ZK UTxO Tree

**Prove that two Merkle roots derive from the same UTxO set using zero-knowledge proofs.**

This implementation uses Groth16 over BLS12-381 with Poseidon hashing. The verifier depends only on BLS12-381 primitives and basic arithmetic — no hash function dependency at runtime.

## Use Case

You have a blob of data (e.g., a Cardano UTxO set) represented in two different content-aware Merkle tree constructions:
- **Tree A**: Original order (tx_id || index || address || value)
- **Tree B**: Address-prepended (address || tx_id || index || value)

This library generates a ZK proof that both Merkle roots correspond to the **same underlying data**, without revealing the data itself.

## Performance

| UTxOs | Setup    | Prove    | Verify  | Proof Size |
|-------|----------|----------|---------|------------|
| 2     | 135ms    | 144ms    | 2.0ms   | 192 bytes  |
| 4     | 249ms    | 276ms    | 2.6ms   | 192 bytes  |
| 8     | 495ms    | 533ms    | 2.2ms   | 192 bytes  |

**Key insight**: Verification is O(1) — constant ~2ms regardless of UTxO count.

## Verifier Dependencies

The minimal verifier requires only:
- ✓ BLS12-381 G1 curve operations (add, scalar mul, MSM)
- ✓ BLS12-381 G2 curve operations
- ✓ BLS12-381 pairing (4 pairings, batchable)
- ✓ Fr field arithmetic

**Not required at verification time:**
- ✗ Poseidon hash implementation
- ✗ Circuit knowledge
- ✗ UTxO structure knowledge

The hash function is "compiled into" the verification key during trusted setup.

## Installation

```bash
# Clone the repository
git clone https://github.com/clawdano/zk-utxo-tree.git
cd zk-utxo-tree

# Build (requires Rust 1.70+)
cargo build --release

# Run the demo
cargo run --release
```

## Usage

### As a Library

```rust
use zk_utxo_tree::{
    UtxOWitness, 
    setup, prove, verify, compute_roots,
    MinimalVerifyingKey, MinimalProof, verify_groth16,
};
use ark_bls12_381::Fr;

fn main() {
    // Create UTxO witnesses
    let utxos = vec![
        UtxOWitness {
            tx_id: vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64), Fr::from(4u64)],
            index: Fr::from(0u64),
            address: vec![Fr::from(100u64); 8],
            lovelace: Fr::from(1_000_000u64),
        },
        // ... more UTxOs
    ];

    // Trusted setup (do once, reuse for same UTxO count)
    let (proving_key, verifying_key) = setup(utxos.len());

    // Generate proof
    let proof_bundle = prove(&proving_key, utxos);
    
    // Verify with arkworks
    let valid = verify(&verifying_key, &proof_bundle);
    assert!(valid);

    // Or verify with minimal verifier (portable)
    let minimal_vk = MinimalVerifyingKey::from_arkworks(&verifying_key);
    let minimal_proof = MinimalProof::from_arkworks(&proof_bundle.proof);
    let valid = verify_groth16(&minimal_vk, &proof_bundle.public_inputs, &minimal_proof);
    assert!(valid);
}
```

### Serialization

```rust
// Serialize verification key (for distribution)
let vk_bytes = minimal_vk.serialize();

// Serialize proof
let proof_bytes = minimal_proof.serialize();

// Deserialize and verify
let vk = MinimalVerifyingKey::deserialize(&vk_bytes);
let proof = MinimalProof::deserialize(&proof_bytes);
let valid = verify_groth16(&vk, &public_inputs, &proof);
```

## Project Structure

```
src/
├── lib.rs       # Library exports
├── main.rs      # Demo/benchmark
├── circuit.rs   # ZK circuit definition (Poseidon Merkle trees)
├── prover.rs    # Groth16 setup and proving
└── verifier.rs  # Minimal BLS12-381 verifier
```

## How It Works

1. **Circuit**: Defines the computation to prove
   - Takes UTxO data as private witness
   - Computes Poseidon hash of each UTxO in both orderings
   - Builds two Merkle trees
   - Outputs both roots as public inputs

2. **Trusted Setup**: Generates proving and verification keys
   - Circuit-specific (depends on UTxO count)
   - One-time ceremony per circuit size

3. **Proving**: Generates a succinct proof
   - Prover knows the UTxO data (private witness)
   - Proof attests: "I know data D such that Tree_A(D) = root_A AND Tree_B(D) = root_B"

4. **Verification**: Checks proof validity
   - Only needs: proof, public inputs (roots), verification key
   - Performs 4 BLS12-381 pairings
   - No knowledge of UTxOs or hash function required

## Comparison: Blake2b vs Poseidon

| Hash Function | Constraints/hash | 10K UTxO Proof | In-circuit Cost |
|---------------|------------------|----------------|-----------------|
| Blake2b       | ~12,000          | ~10 min        | Expensive       |
| Poseidon      | ~280             | ~15 sec        | **43x cheaper** |

This implementation uses Poseidon for efficient in-circuit hashing.

## Security Notes

- The trusted setup uses a deterministic seed for demonstration. **Use proper randomness in production.**
- Poseidon parameters are standard for BLS12-381 (α=5, rate=2, full_rounds=8, partial_rounds=56)
- Proof verification is constant-time

## License

MIT

## Contributing

Issues and PRs welcome!
