//! Dev helper: mint a fake GitHub Actions OIDC token + JWKS for
//! testing /v1/token/github locally. NOT for production.
use base64::Engine as _;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::json;

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn main() {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pem = priv_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
    let jwks = json!({"keys":[{"kty":"RSA","kid":"dev-key","use":"sig","alg":"RS256",
        "n":b64url(&pub_key.n().to_bytes_be()),"e":b64url(&pub_key.e().to_bytes_be())}]});

    let claims = json!({
        "iss":"https://token.actions.githubusercontent.com",
        "aud":"keyden",
        "sub":"repo:myorg/myrepo:ref:refs/heads/main",
        "repository":"myorg/myrepo","repository_owner":"myorg",
        "event_name":"push",
        "workflow_ref":"myorg/myrepo/.github/workflows/ci.yml@refs/heads/main",
        "environment":"staging","runner_environment":"github-hosted",
        "ref":"refs/heads/main","sha":"deadbeef","actor":"octocat",
        "run_id":12345,"run_number":7,"run_attempt":1,
        "iat":1797810000u64,"exp":1897810000u64,"jti":"dev"
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("dev-key".into());
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();

    println!(
        "=== JWKS ===\n{}",
        serde_json::to_string_pretty(&jwks).unwrap()
    );
    println!("=== TOKEN ===\n{token}");
}
