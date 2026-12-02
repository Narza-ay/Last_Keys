//! Authorization matrix (criterion V-Y5): every authenticated route against
//! every kind of invalid credential, every session scope, and another
//! account's identifiers. The list of routes is checked against the router's
//! source, so that a new route cannot be left out of the matrix.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // Offsets while reading the router's source.
    clippy::arithmetic_side_effects
)]

mod common;

use std::collections::BTreeSet;

use axum::http::{Method, StatusCode};
use common::*;
use lk_auth::start_registration;
use lk_core::{DeviceIdentity, PasswordKeys, Platform, VaultKey};
use lk_crypto::MasterPassword;
use lk_protocol::CredentialKind;
use lk_server::Config;
use serde_json::{Value, json};

/// Routes that need no session.
const PUBLIC: &[&str] = &[
    "/v1/health",
    "/v1/accounts/prelogin",
    "/v1/accounts/register/start",
    "/v1/accounts/register/finish",
    "/v1/auth/login/start",
    "/v1/auth/login/finish",
];

/// Which sessions a route accepts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scope {
    /// Any session (full, enrollment, recovery).
    Any,
    /// Full sessions only.
    Full,
    /// Full sessions; recovery sessions for the password credential.
    Credentials,
    /// Full sessions; enrollment sessions for their own device only.
    RegisterDevice,
}

/// One request to an authenticated route, with a well-formed body (so that
/// a refusal can only come from the authorization checks).
struct Call {
    method: Method,
    /// Route template, as written in the router.
    route: &'static str,
    path: String,
    body: Option<Value>,
    scope: Scope,
}

impl Call {
    fn new(
        method: Method,
        route: &'static str,
        path: String,
        body: Option<Value>,
        scope: Scope,
    ) -> Self {
        Self {
            method,
            route,
            path,
            body,
            scope,
        }
    }
}

/// Alice's account: a full session, a second device, a vault with an item.
struct Alice {
    client: ClientAccount,
    full: String,
    vault: VaultKey,
    second_device: DeviceIdentity,
}

async fn login_as_new_device(
    server: &TestServer,
    client: &ClientAccount,
    device: &DeviceIdentity,
) -> String {
    let (_, prelogin) = server
        .post(
            "/v1/accounts/prelogin",
            None,
            &json!({ "email": client.email }),
        )
        .await;
    let kdf = serde_json::from_value(prelogin["kdf"].clone()).unwrap();
    let keys = PasswordKeys::derive(&MasterPassword::new(&client.password).unwrap(), &kdf).unwrap();
    match login(
        server,
        &client.email,
        keys.auth_key(),
        CredentialKind::Password,
        device.device_id(),
    )
    .await
    {
        LoginOutcome::Ok { token, .. } => token,
        _ => panic!("login failed"),
    }
}

/// A second device of `client`, enrolled and registered; returns it and
/// its full session.
async fn second_device(
    server: &TestServer,
    client: &ClientAccount,
    name: &str,
) -> (DeviceIdentity, String) {
    let device = DeviceIdentity::generate().unwrap();
    let token = login_as_new_device(server, client, &device).await;
    let cert = client
        .account
        .keys
        .certify_device(device.public_info(name, Platform::Linux, NOW).unwrap(), NOW)
        .unwrap();
    let (status, body) = server
        .post("/v1/devices", Some(&token), &json!({ "certificate": cert }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    (device, token)
}

async fn alice(server: &TestServer) -> Alice {
    let client = new_client("alice@example.com", "alice master password");
    let full = enrolled(server, &client).await;
    let vault = create_vault(server, &client, &full).await;
    let item = vault.create_item(b"alice's secret").unwrap();
    let (status, _) = push(
        server,
        &full,
        &vault.vault_id(),
        vec![change(item.item_id, 0, Some(&item))],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (second_device, _) = second_device(server, &client, "second").await;
    Alice {
        client,
        full,
        vault,
        second_device,
    }
}

/// A request to every authenticated route, on Alice's resources.
fn calls(alice: &Alice) -> Vec<Call> {
    let keys = &alice.client.account.keys;
    let vault_id = alice.vault.vault_id();
    let item = alice.vault.create_item(b"written by someone else").unwrap();
    let (_, other_wrapped) = keys.create_vault().unwrap();
    let new_device = DeviceIdentity::generate().unwrap();
    let new_cert = keys
        .certify_device(
            new_device.public_info("new", Platform::Linux, NOW).unwrap(),
            NOW,
        )
        .unwrap();
    let revocation = keys
        .revoke_device(alice.second_device.device_id(), NOW)
        .unwrap();
    let (_, request) = start_registration(&alice.client.account.auth_key).unwrap();
    vec![
        Call::new(
            Method::GET,
            "/v1/auth/session",
            "/v1/auth/session".into(),
            None,
            Scope::Any,
        ),
        Call::new(
            Method::POST,
            "/v1/auth/logout",
            "/v1/auth/logout".into(),
            None,
            Scope::Any,
        ),
        Call::new(
            Method::GET,
            "/v1/account/bundle",
            "/v1/account/bundle".into(),
            None,
            Scope::Any,
        ),
        Call::new(
            Method::POST,
            "/v1/account/credentials/start",
            "/v1/account/credentials/start".into(),
            Some(json!({ "credential": "recovery", "request": b64(&request) })),
            Scope::Credentials,
        ),
        Call::new(
            Method::POST,
            "/v1/account/credentials/finish",
            "/v1/account/credentials/finish".into(),
            Some(json!({
                "credential": "recovery",
                "upload": b64(&[0_u8; 32]),
                "bundle": alice.client.account.bundle,
            })),
            Scope::Credentials,
        ),
        Call::new(
            Method::GET,
            "/v1/devices",
            "/v1/devices".into(),
            None,
            Scope::Full,
        ),
        Call::new(
            Method::POST,
            "/v1/devices",
            "/v1/devices".into(),
            Some(json!({ "certificate": new_cert })),
            Scope::RegisterDevice,
        ),
        Call::new(
            Method::POST,
            "/v1/devices/{device_id}/revoke",
            format!("/v1/devices/{}/revoke", alice.second_device.device_id()),
            Some(json!({ "revocation": revocation })),
            Scope::Full,
        ),
        Call::new(
            Method::GET,
            "/v1/vaults",
            "/v1/vaults".into(),
            None,
            Scope::Full,
        ),
        Call::new(
            Method::PUT,
            "/v1/vaults/{vault_id}/key",
            format!("/v1/vaults/{}/key", other_wrapped.vault_id),
            Some(serde_json::to_value(&other_wrapped).unwrap()),
            Scope::Full,
        ),
        Call::new(
            Method::POST,
            "/v1/vaults/{vault_id}/changes",
            format!("/v1/vaults/{vault_id}/changes"),
            Some(json!({ "changes": [change(item.item_id, 0, Some(&item))] })),
            Scope::Full,
        ),
        Call::new(
            Method::GET,
            "/v1/vaults/{vault_id}/changes",
            format!("/v1/vaults/{vault_id}/changes?since=0"),
            None,
            Scope::Full,
        ),
    ]
}

/// Route templates declared in the router (`src/lib.rs`).
fn declared_routes() -> BTreeSet<String> {
    let source = include_str!("../src/lib.rs");
    let mut routes = BTreeSet::new();
    let mut rest = source;
    while let Some(at) = rest.find(".route(") {
        rest = &rest[at + ".route(".len()..];
        let open = rest.find('"').unwrap();
        let close = rest[open + 1..].find('"').unwrap();
        routes.insert(rest[open + 1..open + 1 + close].to_owned());
    }
    routes
}

/// What Alice's account looks like from her full session (without the
/// devices' last activity, which every full-session request updates).
async fn snapshot(server: &TestServer, alice: &Alice) -> Vec<Value> {
    let mut out = Vec::new();
    for path in [
        "/v1/devices".to_owned(),
        "/v1/vaults".to_owned(),
        format!("/v1/vaults/{}/changes?since=0", alice.vault.vault_id()),
        "/v1/account/bundle".to_owned(),
    ] {
        let (status, mut body) = server.get(&path, Some(&alice.full)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        if let Some(devices) = body["devices"].as_array_mut() {
            for device in devices {
                device["last_seen_unix"] = Value::Null;
            }
        }
        out.push(body);
    }
    out
}

#[tokio::test]
async fn every_authenticated_route_is_in_the_matrix() {
    let server = TestServer::default().await;
    let alice = alice(&server).await;
    let mut covered: BTreeSet<String> = calls(&alice).iter().map(|c| c.route.to_owned()).collect();
    covered.extend(PUBLIC.iter().map(|r| (*r).to_owned()));
    assert_eq!(
        declared_routes(),
        covered,
        "add the new route to the authorization matrix"
    );
    server.cleanup().await;
}

#[tokio::test]
async fn invalid_credentials_are_refused_everywhere() {
    // Many logins: above the default per-e-mail rate limit.
    let server = TestServer::start(Config {
        auth_rate_limit_per_minute: 1_000,
        ..Config::default()
    })
    .await;
    let alice = alice(&server).await;
    let routes = calls(&alice);
    // A third device whose sessions outlive its revocation (as if a request
    // raced the revocation): the session check must still refuse them.
    // One session per route: a refused session is deleted on first use.
    let third = DeviceIdentity::generate().unwrap();
    let first = login_as_new_device(&server, &alice.client, &third).await;
    let cert = alice
        .client
        .account
        .keys
        .certify_device(
            third.public_info("third", Platform::Linux, NOW).unwrap(),
            NOW,
        )
        .unwrap();
    let (status, body) = server
        .post("/v1/devices", Some(&first), &json!({ "certificate": cert }))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let mut revoked = Vec::new();
    for _ in &routes {
        revoked.push(login_as_new_device(&server, &alice.client, &third).await);
    }
    sqlx::query("UPDATE devices SET revoked_at = 1 WHERE id = $1")
        .bind(*third.device_id().as_uuid())
        .execute(&server.pool)
        .await
        .unwrap();
    // Logged-out and expired sessions, one per route too.
    let mut logged_out = Vec::new();
    let mut expired = Vec::new();
    for _ in &routes {
        let (token, _) = login_ok(&server, &alice.client).await;
        assert_eq!(
            server
                .call(Method::POST, "/v1/auth/logout", Some(&token), None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        logged_out.push(token);
        expired.push(login_ok(&server, &alice.client).await.0);
    }
    // Expired only now: every login purges expired sessions.
    for token in &expired {
        sqlx::query("UPDATE sessions SET expires_at = 0 WHERE verifier = $1")
            .bind(token_verifier(token).to_vec())
            .execute(&server.pool)
            .await
            .unwrap();
    }
    let before = snapshot(&server, &alice).await;

    for (n, call) in routes.iter().enumerate() {
        let cases: [(&str, Option<&str>, StatusCode); 5] = [
            ("no session", None, StatusCode::UNAUTHORIZED),
            (
                "a malformed token",
                Some("not-a-session-token"),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "a logged-out session",
                Some(&logged_out[n]),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "an expired session",
                Some(&expired[n]),
                StatusCode::UNAUTHORIZED,
            ),
            ("a revoked device", Some(&revoked[n]), StatusCode::FORBIDDEN),
        ];
        for (case, token, expected) in cases {
            let (status, body) = server
                .call(call.method.clone(), &call.path, token, call.body.clone())
                .await;
            assert_eq!(
                status, expected,
                "{} {} with {case}: {body}",
                call.method, call.path
            );
            if expected == StatusCode::FORBIDDEN {
                assert_eq!(
                    body["error"], "device_revoked",
                    "{} {}",
                    call.method, call.path
                );
            }
        }
    }
    assert_eq!(
        snapshot(&server, &alice).await,
        before,
        "a refused request changed something"
    );
    server.cleanup().await;
}

#[tokio::test]
async fn session_scopes_are_enforced_on_every_route() {
    let server = TestServer::default().await;
    let alice = alice(&server).await;
    let before = snapshot(&server, &alice).await;
    // Enrollment: a device that is not registered yet.
    let enrollment =
        login_as_new_device(&server, &alice.client, &DeviceIdentity::generate().unwrap()).await;
    // Recovery: logged in with the recovery key.
    let recovery = match login(
        &server,
        &alice.client.email,
        &alice.client.account.recovery_auth_key,
        CredentialKind::Recovery,
        alice.client.device.device_id(),
    )
    .await
    {
        LoginOutcome::Ok { token, .. } => token,
        _ => panic!("recovery login failed"),
    };
    for (scope_name, token) in [("enrollment", &enrollment), ("recovery", &recovery)] {
        for call in calls(&alice) {
            if call.route == "/v1/auth/logout" {
                // Allowed for every session; it would end this one.
                continue;
            }
            let (status, body) = server
                .call(
                    call.method.clone(),
                    &call.path,
                    Some(token),
                    call.body.clone(),
                )
                .await;
            let allowed = match call.scope {
                Scope::Any => true,
                Scope::Full | Scope::Credentials | Scope::RegisterDevice => false,
            };
            if allowed {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{} {} with {scope_name}: {body}",
                    call.method,
                    call.path
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{} {} with {scope_name}: {body}",
                    call.method,
                    call.path
                );
            }
        }
    }
    // What the narrower scopes may do, they can do.
    let (_, request) = start_registration(&alice.client.account.auth_key).unwrap();
    let (status, body) = server
        .post(
            "/v1/account/credentials/start",
            Some(&recovery),
            &json!({ "credential": "password", "request": b64(&request) }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "recovery may replace the password: {body}"
    );
    assert_eq!(
        snapshot(&server, &alice).await,
        before,
        "a refused request changed something"
    );
    // Logging out works for every scope.
    for token in [&enrollment, &recovery] {
        assert_eq!(
            server
                .call(Method::POST, "/v1/auth/logout", Some(token), None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    server.cleanup().await;
}

#[tokio::test]
async fn another_accounts_identifiers_are_refused() {
    let server = TestServer::default().await;
    let alice = alice(&server).await;
    let mallory = new_client("mallory@example.com", "mallory master password");
    let token = enrolled(&server, &mallory).await;
    let mallory_vault = create_vault(&server, &mallory, &token).await;
    let before = snapshot(&server, &alice).await;
    let alice_ids: Vec<String> = vec![
        alice.vault.vault_id().to_string(),
        alice.second_device.device_id().to_string(),
        alice.client.device.device_id().to_string(),
    ];

    // Reads scoped to the session's account show nothing of Alice's.
    for path in [
        "/v1/account/bundle",
        "/v1/devices",
        "/v1/vaults",
        "/v1/auth/session",
    ] {
        let (status, body) = server.get(path, Some(&token)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let text = body.to_string();
        for id in &alice_ids {
            assert!(!text.contains(id), "{path} shows {id}");
        }
    }
    let (status, body) = server
        .get(
            &format!("/v1/vaults/{}/changes?since=0", alice.vault.vault_id()),
            Some(&token),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().unwrap().len(), 0);

    // Writes to Alice's identifiers are refused.
    let item = alice.vault.create_item(b"from mallory").unwrap();
    let (status, _) = push(
        &server,
        &token,
        &alice.vault.vault_id(),
        vec![change(item.item_id, 0, Some(&item))],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "push into Alice's vault");
    // Revoking Alice's device, with a revocation Mallory can sign (her key)
    // or one copied from Alice's account.
    for revocation in [
        mallory
            .account
            .keys
            .revoke_device(alice.second_device.device_id(), NOW)
            .unwrap(),
        alice
            .client
            .account
            .keys
            .revoke_device(alice.second_device.device_id(), NOW)
            .unwrap(),
    ] {
        let (status, body) = server
            .post(
                &format!("/v1/devices/{}/revoke", alice.second_device.device_id()),
                Some(&token),
                &json!({ "revocation": revocation }),
            )
            .await;
        assert!(
            status.is_client_error(),
            "revoke Alice's device: {status} {body}"
        );
    }
    // Registering a device certified by Alice's account.
    let cert = alice
        .client
        .account
        .keys
        .certify_device(
            DeviceIdentity::generate()
                .unwrap()
                .public_info("x", Platform::Linux, NOW)
                .unwrap(),
            NOW,
        )
        .unwrap();
    let (status, body) = server
        .post("/v1/devices", Some(&token), &json!({ "certificate": cert }))
        .await;
    assert!(
        status.is_client_error(),
        "register Alice's device: {status} {body}"
    );
    // Planting a key under Alice's vault identifier.
    let (_, wrapped) = alice.client.account.keys.create_vault().unwrap();
    let (status, body) = server
        .call(
            Method::PUT,
            &format!("/v1/vaults/{}/key", wrapped.vault_id),
            Some(&token),
            Some(serde_json::to_value(&wrapped).unwrap()),
        )
        .await;
    assert!(
        status.is_client_error(),
        "plant a key in Alice's account: {status} {body}"
    );
    // Replacing Alice's credentials with her bundle.
    let (status, body) = server
        .post(
            "/v1/account/credentials/finish",
            Some(&token),
            &json!({ "credential": "password", "upload": b64(&[0_u8; 32]), "bundle": alice.client.account.bundle }),
        )
        .await;
    assert!(
        status.is_client_error(),
        "replace credentials with Alice's bundle: {status} {body}"
    );

    assert_eq!(
        snapshot(&server, &alice).await,
        before,
        "Mallory changed Alice's account"
    );
    // Mallory's own vault still works (the refusals are not blanket).
    let own = mallory_vault.create_item(b"mallory's own").unwrap();
    let (status, _) = push(
        &server,
        &token,
        &mallory_vault.vault_id(),
        vec![change(own.item_id, 0, Some(&own))],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    server.cleanup().await;
}
