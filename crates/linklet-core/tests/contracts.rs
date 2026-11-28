use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use linklet_core::*;
use serde_json::json;

fn id(n: u128) -> String {
    uuid::Uuid::from_u128(n).to_string()
}

fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 27, 15, 0, 0).unwrap()
}

fn rule() -> ResourceRule {
    ResourceRule {
        destination: "10.50.0.0/16".into(),
        protocol: Protocol::Tcp,
        port_from: Some(443),
        port_to: Some(443),
        action: RuleAction::Allow,
    }
}

fn snapshot() -> DesiredState {
    DesiredState {
        schema_version: 1,
        organization_id: id(1),
        worker_id: id(2),
        revision: 1,
        issued_at: now(),
        expires_at: now() + Duration::seconds(60),
        gateways: vec![GatewayDesired {
            vpn_id: id(3),
            interface_name: "llwg0".into(),
            listen_port: 51820,
            server_address: "10.254.0.1/32".into(),
            peers: vec![PeerDesired {
                device_id: id(4),
                public_key: STANDARD.encode([7; 32]),
                allowed_ips: vec!["100.96.0.2/32".into()],
                expires_at: now() + Duration::seconds(60),
                resources: vec![rule()],
            }],
        }],
    }
}

fn scope() -> WorkerScope {
    WorkerScope {
        organization_id: id(1),
        worker_id: id(2),
    }
}

fn plan() -> ConnectionPlan {
    ConnectionPlan {
        schema_version: 1,
        plan_id: id(5),
        organization_id: id(1),
        revision: 1,
        device_id: id(4),
        device_public_key: STANDARD.encode([7; 32]),
        client_tunnel_address: "100.96.0.2/32".into(),
        expires_at: now() + Duration::seconds(60),
        selected_configurations: vec![id(6)],
        gateways: vec![PlanGateway {
            vpn_id: id(3),
            worker_id: id(2),
            endpoint: "gateway.example.com:51820".into(),
            server_public_key: STANDARD.encode([8; 32]),
            routes: vec!["10.50.0.0/16".into()],
            dns: vec![],
            resources: vec![rule()],
        }],
        policy_revision: 1,
    }
}

fn signed() -> (SignedPlan, PlanTrust) {
    let key = SigningKey::from_bytes(&[11; 32]);
    let plan = plan();
    let signature = STANDARD.encode(key.sign(&canonical_json(&plan).unwrap()).to_bytes());
    let trust = PlanTrust {
        public_key: STANDARD.encode(key.verifying_key().to_bytes()),
        key_id: "pinned-v1".into(),
        device_id: plan.device_id.clone(),
        device_public_key: plan.device_public_key.clone(),
    };
    (
        SignedPlan {
            plan,
            signature,
            key_id: trust.key_id.clone(),
        },
        trust,
    )
}

#[test]
fn exact_snapshot_and_plan_round_trip() {
    let state = snapshot();
    validate_desired_state(&state, &scope(), now()).unwrap();
    validate_initial_worker_adapter(&state).unwrap();
    let encoded = serde_json::to_vec(&state).unwrap();
    assert_eq!(
        state,
        serde_json::from_slice::<DesiredState>(&encoded).unwrap()
    );
    validate_connection_plan(&plan(), now()).unwrap();
    validate_initial_adapter(&plan()).unwrap();
}

#[test]
fn nested_unknown_fields_rejected() {
    for pointer in [
        "",
        "/gateways/0",
        "/gateways/0/peers/0",
        "/gateways/0/peers/0/resources/0",
    ] {
        let mut value = serde_json::to_value(snapshot()).unwrap();
        value
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("command".into(), json!("grant_everything"));
        assert!(serde_json::from_value::<DesiredState>(value).is_err());
    }
}

#[test]
fn signed_unknown_and_duplicate_fields_rejected() {
    let (signed, trust) = signed();
    let mut value = serde_json::to_value(&signed).unwrap();
    value["plan"]["gateways"][0]["private_key"] = json!("secret");
    assert!(verify_signed_plan_json(&serde_json::to_vec(&value).unwrap(), &trust, now()).is_err());
    let raw = String::from_utf8(serde_json::to_vec(&signed).unwrap()).unwrap();
    let duplicated = raw.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(verify_signed_plan_json(duplicated.as_bytes(), &trust, now()).is_err());
}

#[test]
fn ownership_mismatch_fails_closed() {
    let mut state = snapshot();
    state.worker_id = id(99);
    assert_eq!(
        validate_desired_state(&state, &scope(), now())
            .unwrap_err()
            .code,
        "ownership_mismatch"
    );
    state = snapshot();
    state.organization_id = id(99);
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
}

#[test]
fn ids_must_be_canonical_nonzero_uuid() {
    for id in [
        "../a",
        "00000000-0000-0000-0000-000000000000",
        "6BA7B810-9DAD-11D1-80B4-00C04FD430C8",
        "1",
    ] {
        assert!(validate_id(id).is_err());
    }
}

#[test]
fn interface_and_endpoint_injections_rejected() {
    for interface in ["eth0", "llwg0;id", "llwg\n0", "--help", "llwg123456789012"] {
        assert!(validate_interface(interface).is_err());
    }
    for endpoint in [
        "x:0",
        "x:65536",
        "x:80;id",
        "https://x:80",
        "x\n:80",
        "x:80/path",
        "a@b:80",
        "-x:80",
        "[::]:80",
    ] {
        assert!(validate_endpoint(endpoint).is_err(), "{endpoint}");
    }
    for endpoint in [
        "gateway.example.com:51820",
        "192.0.2.1:51820",
        "[2001:db8::1]:51820",
    ] {
        validate_endpoint(endpoint).unwrap();
    }
}

#[test]
fn invalid_public_keys_rejected() {
    for key in [
        "!".into(),
        STANDARD.encode([0; 32]),
        STANDARD.encode([1; 31]),
        STANDARD.encode([1; 33]),
    ] {
        assert!(decode_public_key(&key).is_err());
    }
}

#[test]
fn invalid_protocol_and_action_rejected_by_serde() {
    for (field, value) in [("protocol", "all"), ("action", "accept")] {
        let mut resource = serde_json::to_value(rule()).unwrap();
        resource[field] = json!(value);
        assert!(serde_json::from_value::<ResourceRule>(resource).is_err());
    }
}

#[test]
fn invalid_ports_and_icmp_ports_rejected() {
    for (first, last) in [
        (None, None),
        (Some(0), Some(1)),
        (Some(80), None),
        (None, Some(80)),
        (Some(90), Some(80)),
    ] {
        let mut resource = rule();
        resource.port_from = first;
        resource.port_to = last;
        assert!(validate_resource_rule(&resource).is_err());
    }
    let mut resource = rule();
    resource.protocol = Protocol::Icmp;
    assert!(validate_resource_rule(&resource).is_err());
    resource.port_from = None;
    resource.port_to = None;
    validate_resource_rule(&resource).unwrap();
    resource.protocol = Protocol::Tcp;
    resource.port_from = Some(1);
    resource.port_to = Some(65535);
    validate_resource_rule(&resource).unwrap();
}

#[test]
fn noncanonical_networks_and_command_input_rejected() {
    for network in [
        "10.50.2.1/16",
        "10.50.0.0/16;id",
        "10.50.0.0/033",
        "fd00:0:0:0::/64",
        "01.2.3.4",
    ] {
        assert!(parse_network(network).is_err(), "{network}");
    }
    assert_eq!(parse_network("10.50.1.2").unwrap().prefix_len(), 32);
    assert_eq!(parse_network("fd00::1").unwrap().prefix_len(), 128);
}

#[test]
fn source_masks_must_be_pool_host_routes() {
    for source in [
        "100.96.0.0/24",
        "10.50.0.2/32",
        "100.96.0.2",
        "0.0.0.0/0",
        "fd00::2/128",
    ] {
        let mut state = snapshot();
        state.gateways[0].peers[0].allowed_ips = vec![source.into()];
        assert!(
            validate_desired_state(&state, &scope(), now()).is_err(),
            "{source}"
        );
    }
}

#[test]
fn source_is_not_a_resource_destination() {
    let state = snapshot();
    assert_eq!(state.gateways[0].peers[0].allowed_ips, ["100.96.0.2/32"]);
    assert_ne!(
        state.gateways[0].peers[0].allowed_ips[0],
        state.gateways[0].peers[0].resources[0].destination
    );
    let mut unsafe_state = state;
    unsafe_state.gateways[0].peers[0].resources[0].destination = "100.96.0.0/16".into();
    assert!(validate_desired_state(&unsafe_state, &scope(), now()).is_err());
}

#[test]
fn duplicate_interfaces_ports_and_server_addresses_rejected() {
    for field in ["interface", "port", "server"] {
        let mut state = snapshot();
        let mut second = state.gateways[0].clone();
        second.vpn_id = id(8);
        second.interface_name = "llwg1".into();
        second.listen_port += 1;
        second.server_address = "10.254.0.2/32".into();
        match field {
            "interface" => second.interface_name = "llwg0".into(),
            "port" => second.listen_port = 51820,
            _ => second.server_address = "10.254.0.1/32".into(),
        }
        state.gateways.push(second);
        assert!(validate_desired_state(&state, &scope(), now()).is_err());
    }
}

#[test]
fn duplicate_device_source_or_key_within_interface_rejected() {
    for field in ["device", "source", "key"] {
        let mut state = snapshot();
        let mut peer = state.gateways[0].peers[0].clone();
        peer.device_id = id(9);
        peer.public_key = STANDARD.encode([9; 32]);
        peer.allowed_ips = vec!["100.96.0.3/32".into()];
        match field {
            "device" => peer.device_id = id(4),
            "source" => peer.allowed_ips = vec!["100.96.0.2/32".into()],
            _ => peer.public_key = STANDARD.encode([7; 32]),
        }
        state.gateways[0].peers.push(peer);
        assert!(validate_desired_state(&state, &scope(), now()).is_err());
    }
}

#[test]
fn stable_device_source_at_distinct_gateways_allowed() {
    let mut state = snapshot();
    let mut second = state.gateways[0].clone();
    second.vpn_id = id(8);
    second.interface_name = "llwg1".into();
    second.listen_port += 1;
    second.server_address = "10.254.0.2/32".into();
    state.gateways.push(second);
    validate_desired_state(&state, &scope(), now()).unwrap();
}

#[test]
fn cross_device_source_overlap_rejected_even_across_interfaces() {
    let mut state = snapshot();
    let mut second = state.gateways[0].clone();
    second.vpn_id = id(8);
    second.interface_name = "llwg1".into();
    second.listen_port += 1;
    second.server_address = "10.254.0.2/32".into();
    second.peers[0].device_id = id(9);
    second.peers[0].public_key = STANDARD.encode([9; 32]);
    state.gateways.push(second);
    assert_eq!(
        validate_desired_state(&state, &scope(), now())
            .unwrap_err()
            .code,
        "cross_peer_source_overlap"
    );
}

#[test]
fn server_addresses_cannot_be_client_addresses() {
    let mut state = snapshot();
    state.gateways[0].server_address = "100.96.0.1/32".into();
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
}

#[test]
fn bounded_snapshot_and_peer_leases_enforced() {
    let mut state = snapshot();
    state.expires_at += Duration::seconds(1);
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
    state = snapshot();
    state.gateways[0].peers[0].expires_at += Duration::seconds(1);
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
    assert!(validate_desired_state(&snapshot(), &scope(), now() + Duration::seconds(60)).is_err());
    state = snapshot();
    state.issued_at += Duration::seconds(6);
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
}

#[test]
fn revision_stale_and_changed_same_revision_rejected() {
    let state = snapshot();
    let hash = semantic_desired_hash(&state).unwrap();
    let prior = RevisionRecord {
        revision: 1,
        semantic_hash: hash,
    };
    assert_eq!(
        check_revision(None, 1, hash).unwrap(),
        RevisionDisposition::New
    );
    assert_eq!(
        check_revision(Some(&prior), 1, hash).unwrap(),
        RevisionDisposition::LeaseRenewal
    );
    assert!(check_revision(Some(&prior), 0, hash).is_err());
    let newer = RevisionRecord {
        revision: 2,
        semantic_hash: hash,
    };
    assert_eq!(
        check_revision(Some(&newer), 1, hash).unwrap_err().code,
        "stale_revision"
    );
    let mut changed = state;
    changed.gateways[0].peers[0].resources[0].port_from = Some(444);
    changed.gateways[0].peers[0].resources[0].port_to = Some(444);
    assert_eq!(
        check_revision(Some(&prior), 1, semantic_desired_hash(&changed).unwrap())
            .unwrap_err()
            .code,
        "revision_payload_changed"
    );
}

#[test]
fn semantic_hash_excludes_only_lease_clock_fields() {
    let state = snapshot();
    let mut renewed = state.clone();
    renewed.issued_at += Duration::seconds(10);
    renewed.expires_at += Duration::seconds(10);
    renewed.gateways[0].peers[0].expires_at += Duration::seconds(10);
    assert_eq!(
        semantic_desired_hash(&state).unwrap(),
        semantic_desired_hash(&renewed).unwrap()
    );
    renewed.gateways[0].peers[0].public_key = STANDARD.encode([10; 32]);
    assert_ne!(
        semantic_desired_hash(&state).unwrap(),
        semantic_desired_hash(&renewed).unwrap()
    );
}

#[test]
fn empty_snapshot_is_explicit_valid_deprovision() {
    let mut state = snapshot();
    state.gateways.clear();
    state.revision = 2;
    validate_desired_state(&state, &scope(), now()).unwrap();
    assert_ne!(
        semantic_desired_hash(&snapshot()).unwrap(),
        semantic_desired_hash(&state).unwrap()
    );
}

#[test]
fn valid_ed25519_plan_verifies_with_pinned_identity() {
    let (signed, trust) = signed();
    verify_signed_plan(&signed, &trust, now()).unwrap();
    verify_signed_plan_json(&serde_json::to_vec(&signed).unwrap(), &trust, now()).unwrap();
}

#[test]
fn plan_signature_tampering_and_key_replacement_rejected() {
    let (mut signed, mut trust) = signed();
    signed.plan.gateways[0].endpoint = "attacker.example:51820".into();
    assert!(verify_signed_plan(&signed, &trust, now()).is_err());
    let (signed, _) = self::signed();
    trust.public_key =
        STANDARD.encode(SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes());
    assert!(verify_signed_plan(&signed, &trust, now()).is_err());
}

#[test]
fn plan_device_binding_and_expiry_rejected() {
    let (signed, mut trust) = signed();
    trust.device_id = id(90);
    assert_eq!(
        verify_signed_plan(&signed, &trust, now()).unwrap_err().code,
        "device_binding_mismatch"
    );
    let (_, trust) = self::signed();
    assert_eq!(
        verify_signed_plan(&signed, &trust, now() + Duration::seconds(60))
            .unwrap_err()
            .code,
        "authorization_expired"
    );
}

#[test]
fn raw_plan_verification_preserves_rfc3339_offset_representation() {
    let (signed, trust) = signed();
    let mut value = serde_json::to_value(signed).unwrap();
    value["plan"]["expires_at"] = json!("2026-11-27T15:01:00+00:00");
    let key = SigningKey::from_bytes(&[11; 32]);
    value["signature"] = json!(
        STANDARD.encode(
            key.sign(&canonical_json(&value["plan"]).unwrap())
                .to_bytes()
        )
    );
    verify_signed_plan_json(&serde_json::to_vec(&value).unwrap(), &trust, now()).unwrap();
}

#[test]
fn recursive_canonical_json_is_compact_and_sorted() {
    assert_eq!(
        String::from_utf8(canonical_json(&json!({"z":1,"a":{"y":2,"b":3}})).unwrap()).unwrap(),
        "{\"a\":{\"b\":3,\"y\":2},\"z\":1}"
    );
}

#[test]
fn plan_hash_allows_expiry_only_renewal() {
    let plan = plan();
    let mut renewed = plan.clone();
    renewed.expires_at += Duration::seconds(10);
    assert_eq!(
        semantic_plan_hash(&plan).unwrap(),
        semantic_plan_hash(&renewed).unwrap()
    );
    renewed.policy_revision += 1;
    assert_ne!(
        semantic_plan_hash(&plan).unwrap(),
        semantic_plan_hash(&renewed).unwrap()
    );
}

#[test]
fn cross_gateway_overlap_rejected_atomically() {
    let mut plan = plan();
    let mut second = plan.gateways[0].clone();
    second.vpn_id = id(8);
    second.server_public_key = STANDARD.encode([9; 32]);
    second.routes = vec!["10.50.1.0/24".into()];
    second.resources[0].destination = "10.50.1.0/24".into();
    plan.gateways.push(second);
    assert_eq!(
        validate_connection_plan(&plan, now()).unwrap_err().code,
        "cross_gateway_route_overlap"
    );
}

#[test]
fn resource_routes_cannot_widen_or_omit_authorization() {
    let mut plan = plan();
    plan.gateways[0].routes = vec!["10.0.0.0/8".into()];
    assert!(validate_connection_plan(&plan, now()).is_err());
    plan.gateways[0].routes.clear();
    assert!(validate_connection_plan(&plan, now()).is_err());
}

#[test]
fn initial_adapter_rejects_ipv6_dns_and_full_tunnel() {
    let mut plan = plan();
    plan.gateways[0].routes = vec!["fd50::/64".into()];
    plan.gateways[0].resources[0].destination = "fd50::/64".into();
    validate_connection_plan(&plan, now()).unwrap();
    assert_eq!(
        validate_initial_adapter(&plan).unwrap_err().code,
        "unsupported_ipv6"
    );
    plan = self::plan();
    plan.gateways[0].dns.push(DnsRule {
        suffix: "internal.example".into(),
        servers: vec!["10.50.0.53".into()],
    });
    assert_eq!(
        validate_initial_adapter(&plan).unwrap_err().code,
        "unsupported_dns"
    );
    plan = self::plan();
    plan.gateways[0].routes = vec!["0.0.0.0/0".into()];
    assert_eq!(
        validate_initial_adapter(&plan).unwrap_err().code,
        "unsupported_full_tunnel"
    );
}

#[test]
fn local_conflicts_classify_ipv4_and_ipv6_without_cross_family_false_positive() {
    let mut plan = plan();
    plan.gateways[0].routes.push("fd50::/64".into());
    let conflicts = detect_local_conflicts(
        &plan,
        &[
            "10.50.1.0/24".into(),
            "fd50::/80".into(),
            "100.96.0.0/16".into(),
            "192.168.0.0/16".into(),
        ],
    )
    .unwrap();
    assert_eq!(conflicts.len(), 3);
    assert_eq!(
        conflicts
            .iter()
            .filter(|c| c.kind == LocalConflictKind::RouteOverlap)
            .count(),
        2
    );
    assert_eq!(
        conflicts
            .iter()
            .filter(|c| c.kind == LocalConflictKind::SourceOverlap)
            .count(),
        1
    );
}

#[test]
fn ipv6_overlap_handles_supernets_and_host_routes() {
    let a = parse_network("fd50::/64").unwrap();
    let b = parse_network("fd50::1/128").unwrap();
    let c = parse_network("fd51::/64").unwrap();
    assert!(networks_overlap(&a, &b));
    assert!(networks_overlap(&b, &a));
    assert!(!networks_overlap(&a, &c));
}

#[test]
fn malformed_and_oversized_input_never_validates() {
    assert!(serde_json::from_str::<DesiredState>("{\"schema_version\":1}").is_err());
    let mut state = snapshot();
    state.gateways[0].peers[0].resources = vec![rule(); 257];
    assert!(validate_desired_state(&state, &scope(), now()).is_err());
}

#[test]
fn non_utc_wire_timestamps_rejected() {
    let mut state = serde_json::to_value(snapshot()).unwrap();
    state["issued_at"] = json!("2026-11-27T18:00:00+03:00");
    assert!(serde_json::from_value::<DesiredState>(state).is_err());
}

#[test]
fn python_generated_contract_fixtures_verify_in_rust() {
    let trust: serde_json::Value = serde_json::from_str(include_str!(
        "../../../packages/contracts/fixtures/trust.json"
    ))
    .unwrap();
    let scope = WorkerScope {
        organization_id: trust["organization_id"].as_str().unwrap().into(),
        worker_id: trust["worker_id"].as_str().unwrap().into(),
    };
    let now = trust["test_now"].as_str().unwrap().parse().unwrap();
    let state: DesiredState = serde_json::from_str(include_str!(
        "../../../packages/contracts/fixtures/worker-state.json"
    ))
    .unwrap();
    validate_desired_state(&state, &scope, now).unwrap();
    let pin = PlanTrust {
        public_key: trust["public_key"].as_str().unwrap().into(),
        key_id: trust["key_id"].as_str().unwrap().into(),
        device_id: trust["device_id"].as_str().unwrap().into(),
        device_public_key: trust["device_public_key"].as_str().unwrap().into(),
    };
    let raw = include_bytes!("../../../packages/contracts/fixtures/signed-plan.json");
    let signed = verify_signed_plan_json(raw, &pin, now).unwrap();
    verify_signed_plan(&signed, &pin, now).unwrap();
    validate_initial_adapter(&signed.plan).unwrap();
}

#[test]
fn python_fixture_tampering_fails_signature() {
    let trust: serde_json::Value = serde_json::from_str(include_str!(
        "../../../packages/contracts/fixtures/trust.json"
    ))
    .unwrap();
    let pin = PlanTrust {
        public_key: trust["public_key"].as_str().unwrap().into(),
        key_id: trust["key_id"].as_str().unwrap().into(),
        device_id: trust["device_id"].as_str().unwrap().into(),
        device_public_key: trust["device_public_key"].as_str().unwrap().into(),
    };
    let mut signed: SignedPlan = serde_json::from_str(include_str!(
        "../../../packages/contracts/fixtures/signed-plan.json"
    ))
    .unwrap();
    signed.plan.gateways[0].resources[0].port_from = Some(80);
    assert_eq!(
        verify_signed_plan(
            &signed,
            &pin,
            trust["test_now"].as_str().unwrap().parse().unwrap()
        )
        .unwrap_err()
        .code,
        "invalid_signature"
    );
}
