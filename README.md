# gen_secs

A command-line tool to generate cryptographic secrets for DIDs (Decentralized Identifiers).

## Features

- Generates 4 different key pairs:
  - Ed25519 for verification
  - P-256 for verification
  - secp256k1 for encryption
  - P-256 for encryption
- Automatically copies generated secrets to clipboard
- Outputs secrets in JSON format

## Installation

Make sure you have Rust and Cargo installed, then:

```sh
cargo install --path .
```

## Usage

```sh
gen_secs <DID>
```

Example:
```sh
gen_secs did:example:123
```

This will generate a set of secrets and both print them to stdout and copy them to your clipboard.

## Output Format

The tool generates a JSON array containing 4 secrets with different cryptographic algorithms:

- `key-0`: Ed25519 key pair for verification
- `key-1`: P-256 key pair for verification
- `key-2`: secp256k1 key pair for encryption
- `key-3`: P-256 key pair for encryption

Each key includes the necessary parameters (d, x, y) depending on the key type.

## Dependencies

- clap: Command line argument parsing
- copypasta: Cross-platform clipboard access
- serde_json: JSON serialization/deserialization
- ssi: Cryptographic operations
- affinidi_tdk: Secrets management

## License

MIT
