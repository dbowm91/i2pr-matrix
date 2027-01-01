#!/usr/bin/env python3
"""Adapt the exact upstream signed-package test harness, not product code."""
import pathlib
import sys

path = pathlib.Path(sys.argv[1]) / "crates/i2pr-daemon/src/app_runtime_qualification.rs"
source = path.read_text()
assert source.count("    fn signed_fixture_package_with_capabilities(") == 1
assert source.count('"requested_capabilities": capabilities,') == 1
marker = "    async fn wait_for_managed_transcripts("
assert source.count(marker) == 1
source = source.replace(marker, """    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn signed_external_matrix_probe_private_sam_tls() {
        let external = std::env::var_os(EXTERNAL_APP_BINARY).expect("external Matrix probe required");
        let bytes = std::fs::read(external).expect("external static app");
        for (app_name, label, verified) in [
            ("catalog.matrix.tlsvalid", "valid", true),
            ("catalog.matrix.tlsbadca", "unknown_ca", false),
            ("catalog.matrix.tlsbadsan", "wrong_san", false),
            ("catalog.matrix.tlsprotocol", "protocol", true),
        ] {
            let scratch = Scratch::new("external-matrix-tls");
            let root = scratch.path.join("managed-apps");
            let store = AppStateStore::open(&root).expect("state store opens");
            let app_id = AppId::parse(app_name).expect("Matrix TLS fixture app id");
            let archive = scratch.path.join("matrix.i2prapp");
            let publisher = signed_fixture_package_with_capabilities(&archive, &app_id, &bytes, &["sam"]);
            let installed = store.install_package(&archive).expect("signed probe installs");
            assert_eq!(installed.identity.app_id, app_id);
            store.mutate(|state| {
                state.trusted_publishers.push(publisher.clone());
                state.apps.push(AppPolicy {
                    publisher_id: publisher.clone(),
                    app_id: app_id.clone(),
                    selected: Some(installed.identity.clone()),
                    granted_capabilities: vec![Capability::Sam],
                    launch_profile: Some(LaunchProfile::Secured),
                    autostart: true,
                    max_connections: 4,
                    resource_ceilings: ResourceCeilings {
                        memory_bytes: Some(512 * 1024 * 1024),
                        open_files: Some(64),
                    },
                });
                Ok(())
            }).expect("persist explicit trust and SAM grant");
            let ids = [app_id];
            let (outcome, _) = run_persistent_catalog(&root, &ids, &BTreeSet::new()).await;
            outcome.assert_succeeded("signed secured Matrix TLS probe");
            assert_eq!(outcome.detail("capabilities"), &serde_json::json!(["Sam"]));
            assert_eq!(outcome.detail("sam-matrix-wire")["tls_fixture"], true);
            assert_eq!(outcome.detail("sam-matrix-wire")["closed"], 4);
            assert_eq!(outcome.detail("scope-accepted")["wrong_routes_refused"], 2);
            assert_eq!(outcome.detail("scope-resolved")["lookup"], true);
            let result = outcome.detail("tls-result");
            assert_eq!(result["case"], label);
            assert_eq!(result["verified"], verified);
            if verified {
                assert_eq!(result["tls13"], true);
                assert_eq!(result["http1"], true);
                if label == "protocol" {
                    assert_eq!(result["typed_login"], true);
                    assert_eq!(result["typed_sync"], true);
                    assert_eq!(result["sdk_base_state"], true);
                    assert_eq!(result["wrong_token_refused"], true);
                } else {
                    assert_eq!(result["versions_fixture"], true);
                }
            } else {
                assert_eq!(result["application_bytes"], 0);
            }
            println!("PASS: signed secured SAM-only TLS fixture {label}, verified={verified}, four handles closed");
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn signed_external_matrix_probe_private_sam_wire() {
        let external = std::env::var_os(EXTERNAL_APP_BINARY).expect("external Matrix probe required");
        let bytes = std::fs::read(external).expect("external static app");
        let scratch = Scratch::new("external-matrix");
        let root = scratch.path.join("managed-apps");
        let store = AppStateStore::open(&root).expect("state store opens");
        let app_id = AppId::parse("catalog.matrix.samwire").expect("Matrix probe app id");
        let archive = scratch.path.join("matrix.i2prapp");
        let publisher = signed_fixture_package_with_capabilities(&archive, &app_id, &bytes, &["sam"]);
        let installed = store.install_package(&archive).expect("signed probe installs");
        assert_eq!(installed.identity.app_id, app_id);
        store.mutate(|state| {
            state.trusted_publishers.push(publisher.clone());
            state.apps.push(AppPolicy {
                publisher_id: publisher.clone(),
                app_id: app_id.clone(),
                selected: Some(installed.identity.clone()),
                granted_capabilities: vec![Capability::Sam],
                launch_profile: Some(LaunchProfile::Secured),
                autostart: true,
                max_connections: 4,
                resource_ceilings: ResourceCeilings {
                    memory_bytes: Some(512 * 1024 * 1024),
                    open_files: Some(64),
                },
            });
            Ok(())
        }).expect("persist explicit trust and SAM grant");
        let ids = [app_id];
        let (outcome, _) = run_persistent_catalog(&root, &ids, &BTreeSet::new()).await;
        outcome.assert_succeeded("signed secured Matrix probe");
        assert_eq!(outcome.detail("capabilities"), &serde_json::json!(["Sam"]));
        assert_eq!(outcome.detail("sam-matrix-wire")["opaque_roundtrip"], true);
        assert_eq!(outcome.detail("sam-matrix-wire")["closed"], 4);
        assert_eq!(outcome.detail("scope-accepted")["wrong_routes_refused"], 2);
        assert_eq!(outcome.detail("scope-resolved")["lookup"], true);
        println!("PASS: signed secured apphost, SAM-only grant, private scoped Base32 STREAM opaque roundtrip, four closed handles");
    }

""" + marker)
path.write_text(source)
