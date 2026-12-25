#![no_main]
//! Web session-cookie verification + header credential parsing.
//! Invariant: unauthenticated input never authorizes; only the exact
//! token or a session it minted does, and a session cannot mint or
//! extend itself.
use libfuzzer_sys::fuzz_target;
use oxidation_web::auth::{authorized_at, bearer_authorized, Token};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let token = Token::new("fuzz-token-0123456789abcdef").unwrap();
    let now = 1_700_000_000u64;
    // Arbitrary cookie values must not verify unless they are the
    // session this token minted for a still-valid expiry.
    if token.verify_session(text, now) {
        // The only verifying values are sessions this token minted:
        // re-minting at (expiry - TTL) must reproduce the input.
        let expiry: u64 = text.split('.').nth(1).unwrap().parse().unwrap();
        assert_eq!(text, token.session_value(expiry - 86_400));
    }
    let headers = vec![
        ("Cookie".to_string(), format!("oxidation_token={text}")),
        ("Authorization".to_string(), format!("Bearer {text}")),
    ];
    // Header-plus-cookie is ambiguous and must never authorize.
    assert!(!authorized_at(&token, &headers, now) || text == "fuzz-token-0123456789abcdef");
    let _ = bearer_authorized(&token, &headers[1..]);
});
