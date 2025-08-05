use clap::Parser;
use copypasta::{ClipboardContext, ClipboardProvider};
use serde_json::json;
use ssi::{JWK, jwk::Params};
use affinidi_tdk::secrets_resolver::secrets::Secret;

#[derive(Parser, Debug)]
#[command(name = "gen_secs")]
#[command(about = "Generate secrets from a given DID", long_about = None)]
struct Args {
    /// The DID to use
    did: String,
}

#[derive(Debug)]
struct SecretsWithDid {
    secrets: Vec<Secret>,
    did: String,
}

#[derive(Default)]
struct LocalDidPeerKeys {
    v1_d: Option<String>,
    v1_x: Option<String>,
    v2_d: Option<String>,
    v2_x: Option<String>,
    v2_y: Option<String>,
    e1_d: Option<String>,
    e1_x: Option<String>,
    e1_y: Option<String>,
    e2_d: Option<String>,
    e2_x: Option<String>,
    e2_y: Option<String>,
}

fn generate_secrets(did: &str) -> SecretsWithDid {
    let v_ed25519_key = JWK::generate_ed25519().unwrap();
    let e_secp256k1_key = JWK::generate_secp256k1();
    let v_p256 = JWK::generate_p256();
    let e_p256 = JWK::generate_p256();

    let mut local_did_peer_keys = LocalDidPeerKeys {
        v1_d: None,
        v1_x: None,
        v2_d: None,
        v2_y: None,
        v2_x: None,
        e1_d: None,
        e1_x: None,
        e1_y: None,
        e2_d: None,
        e2_x: None,
        e2_y: None,
    };

    if let Params::OKP(map) = v_ed25519_key.clone().params {
        local_did_peer_keys.v1_d = Some(String::from(map.private_key.clone().unwrap()));
        local_did_peer_keys.v1_x = Some(String::from(map.public_key.clone()));
    }

    if let Params::EC(map) = v_p256.clone().params {
        local_did_peer_keys.v2_d = Some(String::from(map.ecc_private_key.clone().unwrap()));
        local_did_peer_keys.v2_x = Some(String::from(map.x_coordinate.clone().unwrap()));
        local_did_peer_keys.v2_y = Some(String::from(map.y_coordinate.clone().unwrap()));
    }

    if let Params::EC(map) = e_secp256k1_key.clone().params {
        local_did_peer_keys.e1_d = Some(String::from(map.ecc_private_key.clone().unwrap()));
        local_did_peer_keys.e1_x = Some(String::from(map.x_coordinate.clone().unwrap()));
        local_did_peer_keys.e1_y = Some(String::from(map.y_coordinate.clone().unwrap()));
    }

    if let Params::EC(map) = e_p256.clone().params {
        local_did_peer_keys.e2_d = Some(String::from(map.ecc_private_key.clone().unwrap()));
        local_did_peer_keys.e2_x = Some(String::from(map.x_coordinate.clone().unwrap()));
        local_did_peer_keys.e2_y = Some(String::from(map.y_coordinate.clone().unwrap()));
    }

    let secrets = vec![
        Secret::from_str(
            &format!("{}#key-0", did).to_owned(),
            &json!({
                "crv": "Ed25519",
                "d":  local_did_peer_keys.v1_d,
                "kty": "OKP",
                "x": local_did_peer_keys.v1_x
            }),
        )
        .unwrap(),
        Secret::from_str(
            &format!("{}#key-1", did),
            &json!({
                "crv": "P-256",
                "d":  local_did_peer_keys.v2_d,
                "kty": "EC",
                "x": local_did_peer_keys.v2_x,
                "y": local_did_peer_keys.v2_y
            }),
        )
        .unwrap(),
        Secret::from_str(
            &format!("{}#key-2", did),
            &json!({
                "crv": "secp256k1",
                "d": local_did_peer_keys.e1_d,
                "kty": "EC",
                "x": local_did_peer_keys.e1_x,
                "y": local_did_peer_keys.e1_y,
            }),
        )
        .unwrap(),
        Secret::from_str(
            &format!("{}#key-3", did),
            &json!({
                "crv": "P-256",
                "d":  local_did_peer_keys.e2_d,
                "kty": "EC",
                "x": local_did_peer_keys.e2_x,
                "y": local_did_peer_keys.e2_y
            }),
        )
        .unwrap(),
    ];

    SecretsWithDid {
        secrets: secrets,
        did: did.to_string(),
    }
}

fn main() {
    let args = Args::parse();
    let result = generate_secrets(&args.did);
    let json_output = serde_json::to_string_pretty(&result.secrets).unwrap();

    println!("{}", json_output);

    let mut ctx = ClipboardContext::new().unwrap();
    ctx.set_contents(json_output.clone()).unwrap();
    println!("✅ Secrets copied to clipboard.");
}
