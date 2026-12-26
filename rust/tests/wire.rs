use pcoip_rs::{
    broker::{self, Allocation, Capabilities, ClientInfo, Version},
    crypto,
    signaling::{self, MessageType},
    tlv,
};
use serde_json::Value;
fn fixtures(text: &str) -> Vec<Value> {
    serde_json::from_str::<Value>(text).unwrap()["fixtures"]
        .as_array()
        .unwrap()
        .clone()
}
fn string(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap().to_owned()
}

#[cfg_attr(test, test)]
fn serializers_match_original_arm64_machine_code() {
    for fixture in fixtures(include_str!("fixtures/arm64-wire.json")) {
        let expected = hex::decode(fixture["hex"].as_str().unwrap()).unwrap();
        let mut bytes = Vec::new();
        match fixture["kind"].as_str().unwrap() {
            "tlv32" => tlv::write_u32(
                &mut bytes,
                fixture["tag"].as_u64().unwrap() as u32,
                fixture["value"].as_u64().unwrap() as u32,
            )
            .unwrap(),
            "tlvraw" => tlv::write(
                &mut bytes,
                fixture["tag"].as_u64().unwrap() as u32,
                &hex::decode(fixture["payload"].as_str().unwrap()).unwrap(),
            )
            .unwrap(),
            "ssig" => {
                let kind = match fixture["message"].as_str().unwrap() {
                    "ack" => MessageType::Ack,
                    "bye_ok" => MessageType::ByeOk,
                    "ping" => MessageType::Ping,
                    "pong" => MessageType::Pong,
                    "bye" => MessageType::Bye,
                    _ => unreachable!(),
                };
                bytes =
                    signaling::encode_control(kind, fixture["reason"].as_u64().map(|v| v as u32))
                        .unwrap();
                let parsed = signaling::decode(&bytes).unwrap();
                assert_eq!(parsed.kind, kind);
            }
            _ => unreachable!(),
        }
        assert_eq!(bytes, expected, "{fixture}");
    }
}
#[cfg_attr(test, test)]
fn xml_builders_match_original_arm64_machine_code() {
    for f in fixtures(include_str!("fixtures/arm64-broker.json")) {
        let body = match f["kind"].as_str().unwrap() {
            "hello" => {
                let m = &f["metadata"];
                let info = ClientInfo {
                    product_name: string(m, "product_name"),
                    product_version: string(m, "product_version"),
                    platform: string(m, "platform"),
                    locale: string(m, "locale"),
                    hostname: string(m, "hostname"),
                    serial_number: string(m, "serial_number"),
                    server_ip: string(m, "server_ip"),
                    server_hostname: string(m, "server_hostname"),
                };
                let version = if f["version"] == "2.1.0" {
                    Version::V21
                } else {
                    Version::V22
                };
                broker::hello(
                    &info,
                    version,
                    Capabilities {
                        oauth: f["oauth"].as_bool().unwrap(),
                        smartcard: f["smartcard"].as_bool().unwrap(),
                    },
                )
            }
            "resources" => broker::resources().to_owned(),
            "allocate" => broker::allocate(&Allocation {
                resource_id: f["resource_id"].as_str().unwrap(),
                timezone: f["timezone"].as_str().unwrap(),
                client_ip: f["client_ip"].as_str().unwrap(),
                mac_address: f["mac_address"].as_str().unwrap(),
            }),
            _ => unreachable!(),
        };
        assert_eq!(body, f["xml"].as_str().unwrap(), "{f}");
    }
}
#[cfg_attr(test, test)]
fn aes_envelopes_match_independent_openssl_vectors() {
    for f in fixtures(include_str!("fixtures/openssl-aes-gcm.json")) {
        let key: [u8; 32] = hex::decode(f["key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let iv: [u8; 16] = hex::decode(f["iv"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let clear = hex::decode(f["plaintext"].as_str().unwrap()).unwrap();
        let packed = crypto::seal_with_iv(&key, &iv, &clear).unwrap();
        assert_eq!(hex::encode(&packed), f["packed"].as_str().unwrap());
        assert_eq!(*crypto::open(&key, &packed).unwrap(), clear);
        for i in [0, 16, packed.len() - 1] {
            let mut corrupted = packed.clone();
            corrupted[i] ^= 1;
            assert!(crypto::open(&key, &corrupted).is_err());
        }
    }
}
#[cfg_attr(test, test)]
fn wrapped_key_is_decryptable_with_pkcs1v15_and_payload_authenticated() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rand::{SeedableRng, rngs::StdRng};
    use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
    use zeroize::Zeroizing;
    let mut rng = StdRng::seed_from_u64(42);
    let private = RsaPrivateKey::new(&mut rng, 1024).unwrap();
    let public = RsaPublicKey::from(&private);
    let clear = b"<password>secret</password>";
    let sealed = crypto::seal(&mut rng, &public, clear).unwrap();
    let wrapped = STANDARD.decode(&*sealed.session_encryption_key).unwrap();
    let key = Zeroizing::new(private.decrypt(Pkcs1v15Encrypt, &wrapped).unwrap());
    let key: [u8; 32] = key.as_slice().try_into().unwrap();
    assert_eq!(sealed.key().as_slice(), key.as_slice());
    let packed = STANDARD.decode(&*sealed.authentication_blob).unwrap();
    assert_eq!(&*crypto::open(&key, &packed).unwrap(), clear);
}
#[cfg_attr(test, test)]
fn malformed_signaling_is_rejected_without_panics() {
    let ack = hex::decode("737369670000000400000003").unwrap();
    for len in 0..ack.len() {
        assert!(signaling::decode(&ack[..len]).is_err());
    }
    let mut unknown = ack.clone();
    unknown[11] = 8;
    assert!(signaling::decode(&unknown).is_err());
    let mut huge = ack.clone();
    huge[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(signaling::decode(&huge).is_err());
    assert!(tlv::write(&mut Vec::new(), 0, b"").is_err());
    let mut raw = Vec::new();
    tlv::write(&mut raw, 1, b"abc").unwrap();
    assert!(
        tlv::Reader::new(&raw[..raw.len() - 1])
            .unwrap()
            .read()
            .is_err()
    );
    let mut bye = signaling::encode_control(MessageType::Bye, None).unwrap();
    assert_eq!(signaling::decode(&bye).unwrap().disconnect_reason, Some(0));
    tlv::write_u32(&mut bye, u32::from_be_bytes(*b"extn"), 99).unwrap();
    assert_eq!(signaling::decode(&bye).unwrap().disconnect_reason, Some(0));
}
#[cfg_attr(test, test)]
fn xml_values_cannot_inject_tags_and_external_entities_are_rejected() {
    let input = "<&>\"'";
    let blob = broker::password_blob(input);
    let doc = roxmltree::Document::parse(&blob).unwrap();
    assert_eq!(doc.root_element().text(), Some(input));
    assert!(broker::Response::parse("<!DOCTYPE x [<!ENTITY remote SYSTEM 'file:///etc/passwd'>]><pcoip-client version='2.2'>&remote;</pcoip-client>".into()).is_err());
    assert!(broker::Response::parse("<unrelated/>".into()).is_err());
}

#[cfg_attr(test, test)]
fn psdp_fields_match_original_arm64_machine_code() {
    use pcoip_rs::psdp;
    use rand::{SeedableRng, rngs::StdRng};
    use zeroize::Zeroizing;
    for f in fixtures(include_str!("fixtures/arm64-psdp.json")) {
        let bytes = match f["kind"].as_str().unwrap() {
            "general" => psdp::general(&psdp::GeneralOffer {
                endpoint_advertisement: &hex::decode(f["eadv"].as_str().unwrap()).unwrap(),
                client_ip: f["client_ip"].as_str().unwrap(),
                mac: hex::decode(f["mac"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                client_pri: f["priority"].as_u64().unwrap() as u32,
                connect_tag: f["connect_tag"].as_str().unwrap(),
                udp_port: f["udp_port"].as_u64().map(|v| v as u16),
            })
            .unwrap(),
            "encryption2" | "encryption2_scs" => {
                let mut offer = psdp::Aes256Offer {
                    key: Zeroizing::new(
                        hex::decode(f["key"].as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    ),
                    salt: f["salt"].as_u64().unwrap() as u32,
                    spi: f["spi"].as_u64().unwrap() as u32,
                };
                if f["kind"] == "encryption2_scs" {
                    let mask = hex::decode(f["mask"].as_str().unwrap()).unwrap();
                    for (byte, mask) in offer.key.iter_mut().zip(mask) {
                        *byte ^= mask;
                    }
                }
                let bytes = offer.encode(&mut StdRng::seed_from_u64(0), None).unwrap();
                let answer = psdp::parse_aes256_answer(&bytes, None).unwrap();
                assert_eq!(answer.key, offer.key);
                assert_eq!(answer.salt, offer.salt);
                assert_eq!(answer.spi, offer.spi);
                bytes.to_vec()
            }
            _ => unreachable!(),
        };
        assert_eq!(hex::encode(bytes), f["hex"].as_str().unwrap());
    }
}
#[cfg_attr(test, test)]
fn wrapped_psdp_keys_are_authenticated_and_duplicates_rejected() {
    use pcoip_rs::psdp;
    use rand::{SeedableRng, rngs::StdRng};
    use zeroize::Zeroizing;
    let offer = psdp::Aes256Offer {
        key: Zeroizing::new([0xab; 32]),
        salt: 1,
        spi: 2,
    };
    let broker_key = [0x12; 32];
    let bytes = offer
        .encode(&mut StdRng::seed_from_u64(1), Some(&broker_key))
        .unwrap();
    assert!(psdp::parse_aes256_answer(&bytes, None).is_err());
    assert!(psdp::parse_aes256_answer(&bytes, Some(&[0; 32])).is_err());
    let answer = psdp::parse_aes256_answer(&bytes, Some(&broker_key)).unwrap();
    assert_eq!(answer.key, offer.key);
    let mut duplicate = bytes.to_vec();
    tlv::write_u32(&mut duplicate, u32::from_be_bytes(*b"2spi"), 3).unwrap();
    assert!(psdp::parse_aes256_answer(&duplicate, Some(&broker_key)).is_err());
    let offer = psdp::Aes256Offer {
        key: Zeroizing::new([0xab; 32]),
        salt: 1,
        spi: 256,
    };
    let mask = [0x72; 32];
    let bytes = offer
        .encode_scs(&mut StdRng::seed_from_u64(2), Some(&broker_key), &mask)
        .unwrap();
    let masked = psdp::parse_aes256_answer(&bytes, Some(&broker_key)).unwrap();
    assert_eq!(*masked.key, [0xab ^ 0x72; 32]);
    let recovered = psdp::parse_scs_aes256_answer(&bytes, Some(&broker_key), &mask).unwrap();
    assert_eq!(*recovered.key, *offer.key);
    assert_eq!(*offer.key, [0xab; 32]);
    // Plain path (no mutual authentication, captured official 2key(32)):
    // the masked key travels raw and a wrapped field is rejected.
    let plain = offer
        .encode_scs(&mut StdRng::seed_from_u64(2), None, &mask)
        .unwrap();
    let raw = psdp::parse_aes256_answer(&plain, None).unwrap();
    assert_eq!(*raw.key, [0xab ^ 0x72; 32]);
    assert_eq!(
        *psdp::parse_scs_aes256_answer(&plain, None, &mask)
            .unwrap()
            .key,
        [0xab; 32]
    );
    assert!(psdp::parse_scs_aes256_answer(&bytes, None, &mask).is_err());
}
#[cfg_attr(test, test)]
fn data_subheader_matches_original_arm64_encoder_and_darwin_calling_convention() {
    use pcoip_rs::data_header::DataHeader;
    for fixture in fixtures(include_str!("fixtures/arm64-data-header.json")) {
        let f = fixture["fields"].as_array().unwrap();
        let v: Vec<u64> = f.iter().map(|n| n.as_u64().unwrap()).collect();
        let h = DataHeader {
            bytes: [v[0] as u8, v[1] as u8, v[2] as u8, v[3] as u8],
            words: [v[4] as u16, v[5] as u16],
            dwords: [v[6] as u32, v[7] as u32],
        };
        let bytes = h.encode();
        assert_eq!(hex::encode(bytes), fixture["hex"].as_str().unwrap());
        assert_eq!(DataHeader::decode(&bytes).unwrap(), h);
        for n in 0..16 {
            assert!(DataHeader::decode(&bytes[..n]).is_err());
        }
    }
}
#[cfg_attr(test, test)]
fn session_hello_matches_original_arm64_signature_and_content_length() {
    use pcoip_rs::session_http;
    for f in fixtures(include_str!("fixtures/arm64-session-http.json")) {
        let request = if f["kind"] == "reject" {
            session_http::reject().unwrap()
        } else {
            let hello = session_http::Hello {
                version: f["version"].as_str().unwrap(),
                session_id: hex::decode(f["session_id"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                hash_session_id: f["hash_session_id"].as_bool().unwrap(),
                server_thumbprint: hex::decode(f["thumbprint"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                server_name: f["server_name"].as_str().unwrap(),
                connect_tag: f["connect_tag"].as_str().unwrap(),
                spi: 0,
            };
            if f["security"].is_null() {
                session_http::hello(&hello).unwrap()
            } else {
                let mut scalar = [0u8; 32];
                scalar[31] = 1;
                let authentication = pcoip_rs::mutual_auth::MutualAuthentication::with_key(
                    p256::SecretKey::from_slice(&scalar).unwrap(),
                    hello.connect_tag,
                    std::array::from_fn(|i| i as u8),
                )
                .unwrap();
                session_http::hello_with_security(&hello, &authentication).unwrap()
            }
        };
        assert_eq!(
            std::str::from_utf8(&request).unwrap(),
            f["request"].as_str().unwrap()
        );
    }
}
#[cfg_attr(test, test)]
fn binary_secure_framing_handles_partial_and_coalesced_reads() {
    use pcoip_rs::secure_frame;
    let ping = signaling::encode_control(MessageType::Ping, None).unwrap();
    let frame = secure_frame::encode(&ping).unwrap();
    assert_eq!(&frame[..8], &[0, 0, 0, 0, 0, 0, 0, 12]);
    for n in 0..frame.len() {
        assert!(secure_frame::decode(&frame[..n]).unwrap().is_none());
    }
    let coalesced = [frame.as_slice(), frame.as_slice()].concat();
    let (parsed, used) = secure_frame::decode(&coalesced).unwrap().unwrap();
    assert_eq!(parsed, ping);
    assert_eq!(used, frame.len());
    assert_eq!(
        secure_frame::decode(&coalesced[used..]).unwrap().unwrap().0,
        ping
    );
    let bad = [0, 0, 0, 0, 255, 255, 255, 255];
    assert!(secure_frame::decode(&bad).is_err());
    assert!(secure_frame::encode(b"<XML/>").is_err());
}
#[cfg_attr(test, test)]
fn broker_hello_response_uses_recovered_hierarchy_and_first_duplicate() {
    let xml = "<pcoip-client version='2.2'><hello-resp><next-authentication><authentication-methods><method>AUTHENTICATE_VIA_PASSWORD</method></authentication-methods><domains><domain>EXAMPLE</domain></domains></next-authentication><session-certificate><certificate-list><certificate>certificate-placeholder</certificate></certificate-list></session-certificate></hello-resp></pcoip-client>";
    let response = broker::Response::parse(xml.into()).unwrap();
    let hello = response.hello_details().unwrap();
    assert_eq!(hello.version, Version::V22);
    assert_eq!(hello.authentication_methods, ["AUTHENTICATE_VIA_PASSWORD"]);
    assert_eq!(hello.domains, ["EXAMPLE"]);
    assert_eq!(hello.session_certificates, ["certificate-placeholder"]);
    let duplicate=xml.replace("</next-authentication>","<authentication-methods><method>AUTHENTICATION_NOT_REQUIRED</method></authentication-methods></next-authentication>");
    // Native parsers use rapidxml first_node: the first duplicate wins.
    assert_eq!(
        broker::Response::parse(duplicate)
            .unwrap()
            .hello_details()
            .unwrap()
            .authentication_methods,
        ["AUTHENTICATE_VIA_PASSWORD"]
    );
    let auth=broker::Response::parse("<pcoip-client version='2.2'><authenticate-resp><result-id>AUTH_FAILED_ACCESS_DENIED</result-id></authenticate-resp></pcoip-client>".into()).unwrap();
    assert_eq!(
        auth.result_id("authenticate-resp").unwrap(),
        "AUTH_FAILED_ACCESS_DENIED"
    );
}

#[cfg_attr(test, test)]
fn input_records_match_original_arm64_queue_encoders() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-input.json")).unwrap();
    for fixture in fixtures["fixtures"].as_array().unwrap() {
        let actual = match fixture["kind"].as_str().unwrap() {
            "keyboard" => pcoip_rs::input::keyboard_record(
                0x12345678,
                fixture["code"].as_u64().unwrap() as u32,
                fixture["flags"].as_u64().unwrap() as u8,
            ),
            "mouse" => {
                let words = std::array::from_fn(|i| fixture["words"][i].as_u64().unwrap() as u16);
                let bytes = std::array::from_fn(|i| fixture["bytes"][i].as_u64().unwrap() as u8);
                pcoip_rs::input::mouse_record(0x12345678, words, bytes)
            }
            _ => panic!("unknown fixture"),
        };
        assert_eq!(hex::encode(actual), fixture["hex"].as_str().unwrap());
    }
}

#[cfg_attr(test, test)]
fn segmentation_matches_original_arm64_at_mtu_boundaries() {
    assert!(pcoip_rs::segmentation::segment(&vec![0; 65537], &[], 9, 0).is_err());
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-sar.json")).unwrap();
    for fixture in fixtures["fixtures"].as_array().unwrap() {
        let payload = hex::decode(fixture["payload"].as_str().unwrap()).unwrap();
        let header = hex::decode(fixture["user_header"].as_str().unwrap()).unwrap();
        let packets = pcoip_rs::segmentation::segment(
            &payload,
            &header,
            fixture["mtu"].as_u64().unwrap() as usize,
            0,
        )
        .unwrap();
        let expected = fixture["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            packets.into_iter().map(hex::encode).collect::<Vec<_>>(),
            expected
        );
    }
    assert!(pcoip_rs::segmentation::segment(&[0], &[0; 4], 12, 0).is_err());
    assert!(pcoip_rs::segmentation::segment(&[0], &[], 65544, 0).is_err());
}

#[allow(dead_code)]
pub fn run_self_tests() -> Vec<&'static str> {
    let mut completed = Vec::new();
    endpoint_advertisement_matches_original_protobuf_serializer();
    completed.push("endpoint_advertisement_matches_original_protobuf_serializer");
    authenticated_stream_handles_fragmentation_and_rejects_peer_tampering();
    completed.push("authenticated_stream_handles_fragmentation_and_rejects_peer_tampering");
    janus_identity_matches_original_arm64();
    completed.push("janus_identity_matches_original_arm64");
    serializers_match_original_arm64_machine_code();
    completed.push("serializers_match_original_arm64_machine_code");
    xml_builders_match_original_arm64_machine_code();
    completed.push("xml_builders_match_original_arm64_machine_code");
    aes_envelopes_match_independent_openssl_vectors();
    completed.push("aes_envelopes_match_independent_openssl_vectors");
    wrapped_key_is_decryptable_with_pkcs1v15_and_payload_authenticated();
    completed.push("wrapped_key_is_decryptable_with_pkcs1v15_and_payload_authenticated");
    malformed_signaling_is_rejected_without_panics();
    completed.push("malformed_signaling_is_rejected_without_panics");
    xml_values_cannot_inject_tags_and_external_entities_are_rejected();
    completed.push("xml_values_cannot_inject_tags_and_external_entities_are_rejected");
    psdp_fields_match_original_arm64_machine_code();
    completed.push("psdp_fields_match_original_arm64_machine_code");
    wrapped_psdp_keys_are_authenticated_and_duplicates_rejected();
    completed.push("wrapped_psdp_keys_are_authenticated_and_duplicates_rejected");
    data_subheader_matches_original_arm64_encoder_and_darwin_calling_convention();
    completed.push("data_subheader_matches_original_arm64_encoder_and_darwin_calling_convention");
    session_hello_matches_original_arm64_signature_and_content_length();
    completed.push("session_hello_matches_original_arm64_signature_and_content_length");
    binary_secure_framing_handles_partial_and_coalesced_reads();
    completed.push("binary_secure_framing_handles_partial_and_coalesced_reads");
    broker_hello_response_uses_recovered_hierarchy_and_first_duplicate();
    completed.push("broker_hello_response_uses_recovered_hierarchy_and_first_duplicate");
    input_records_match_original_arm64_queue_encoders();
    completed.push("input_records_match_original_arm64_queue_encoders");
    segmentation_matches_original_arm64_at_mtu_boundaries();
    completed.push("segmentation_matches_original_arm64_at_mtu_boundaries");
    broker_encrypted_xml_replaces_nodes_and_rejects_tampering();
    completed.push("broker_encrypted_xml_replaces_nodes_and_rejects_tampering");
    broker_session_certificate_accepts_pem_and_base64_der();
    completed.push("broker_session_certificate_accepts_pem_and_base64_der");
    modern_video_offer_matches_original_arm64_encoder();
    completed.push("modern_video_offer_matches_original_arm64_encoder");
    mutual_authentication_matches_arm64_kdf_and_openssl_ecdh_vectors();
    completed.push("mutual_authentication_matches_arm64_kdf_and_openssl_ecdh_vectors");
    allocation_handoff_preserves_secrets_and_validates_targets();
    completed.push("allocation_handoff_preserves_secrets_and_validates_targets");
    session_http_reassembly_bounds_and_coalesced_binary_frames();
    completed.push("session_http_reassembly_bounds_and_coalesced_binary_frames");
    version_signatures_authenticate_negotiation_and_intermediaries();
    completed.push("version_signatures_authenticate_negotiation_and_intermediaries");
    data_encryption_matches_arm64_headers_nonce_padding_and_receiver_window();
    completed.push("data_encryption_matches_arm64_headers_nonce_padding_and_receiver_window");
    video_access_units_match_independent_ffmpeg_fixture_and_reject_bad_streams();
    completed.push("video_access_units_match_independent_ffmpeg_fixture_and_reject_bad_streams");
    input_state_releases_held_keys_and_normalizes_pointer_with_pixel_deltas();
    completed.push("input_state_releases_held_keys_and_normalizes_pointer_with_pixel_deltas");
    sar_reassembly_accepts_native_fragments_and_resets_on_missing_start();
    completed.push("sar_reassembly_accepts_native_fragments_and_resets_on_missing_start");
    verification_token_binds_session_and_both_points_like_original_arm64();
    completed.push("verification_token_binds_session_and_both_points_like_original_arm64");
    completed
}

#[cfg_attr(test, test)]
fn broker_encrypted_xml_replaces_nodes_and_rejects_tampering() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key = [7; 32];
    let plaintext = b"<resource><resource-name>Desktop</resource-name><resource-id>id</resource-id><resource-type>DESKTOP</resource-type><protocols><protocol>PCOIP</protocol></protocols></resource>";
    let packed = crypto::seal_with_iv(&key, &[8; 16], plaintext).unwrap();
    let xml = format!(
        "<pcoip-client version=\"2.2\"><get-resource-list-resp><result-id>LIST_SUCCESSFUL</result-id><authentication-blob>{}</authentication-blob></get-resource-list-resp></pcoip-client>",
        STANDARD.encode(&packed)
    );
    let response = broker::Response::parse(xml).unwrap();
    let decrypted = response.decrypt_authentication_blobs(&key).unwrap();
    let resources = decrypted.resources().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].name, "Desktop");
    assert_eq!(resources[0].protocols, ["PCOIP"]);
    assert!(
        !decrypted
            .field_names()
            .iter()
            .any(|n| n == "authentication-blob")
    );
    assert!(response.decrypt_authentication_blobs(&[9; 32]).is_err());
    let recursive = crypto::seal_with_iv(
        &key,
        &[8; 16],
        b"<authentication-blob>nested</authentication-blob>",
    )
    .unwrap();
    let xml = format!(
        "<pcoip-client version=\"2.2\"><authentication-blob>{}</authentication-blob></pcoip-client>",
        STANDARD.encode(recursive)
    );
    assert!(
        broker::Response::parse(xml)
            .unwrap()
            .decrypt_authentication_blobs(&key)
            .is_err()
    );
    let duplicate = broker::Response::parse("<pcoip-client version=\"2.2\"><get-resource-list-resp><result-id>LIST_SUCCESSFUL</result-id><resource><resource-name>A</resource-name><resource-id>a</resource-id><resource-id>b</resource-id><resource-type>DESKTOP</resource-type></resource></get-resource-list-resp></pcoip-client>".into()).unwrap();
    assert_eq!(
        duplicate.resources().unwrap()[0].id,
        "a",
        "first duplicate wins"
    );
}

#[cfg_attr(test, test)]
fn broker_session_certificate_accepts_pem_and_base64_der() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use der::{DecodePem, Encode};
    use rsa::traits::PublicKeyParts;
    let pem = include_str!("fixtures/session-certificate.pem");
    let from_pem = pcoip_rs::certificates::encryption_key(pem).unwrap();
    let der = x509_cert::Certificate::from_pem(pem)
        .unwrap()
        .to_der()
        .unwrap();
    let from_der = pcoip_rs::certificates::encryption_key(&STANDARD.encode(der)).unwrap();
    assert_eq!(from_pem, from_der);
    assert_eq!(from_pem.n().bits(), 2048);
    assert!(pcoip_rs::certificates::encryption_key("not a certificate").is_err());
}

#[cfg_attr(test, test)]
fn modern_video_offer_matches_original_arm64_encoder() {
    use pcoip_rs::media::{CodecCapability, modern_video};
    for fixture in fixtures(include_str!("fixtures/arm64-video-offer.json")) {
        let parameters = fixture["codecs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| hex::decode(c["parameters"].as_str().unwrap()).unwrap())
            .collect::<Vec<_>>();
        let codecs = fixture["codecs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(&parameters)
            .map(|(c, p)| CodecCapability {
                identifier: hex::decode(c["identifier"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                parameters: p,
            })
            .collect::<Vec<_>>();
        let flags = std::array::from_fn(|i| fixture["flags"][i].as_u64().unwrap() as u8);
        assert_eq!(
            hex::encode(modern_video(&codecs, flags).unwrap()),
            fixture["hex"].as_str().unwrap()
        );
    }
    assert!(modern_video(&[], [0; 2]).is_err());
    let parameters = [0; 512];
    let codecs = (0..16)
        .map(|_| CodecCapability {
            identifier: *b"test",
            parameters: &parameters,
        })
        .collect::<Vec<_>>();
    assert!(modern_video(&codecs, [0; 2]).is_err());
}

#[cfg_attr(test, test)]
fn mutual_authentication_matches_arm64_kdf_and_openssl_ecdh_vectors() {
    use pcoip_rs::mutual_auth::{MutualAuthentication, derive_from_shared_secret};
    for fixture in fixtures(include_str!("fixtures/arm64-mutual-kdf.json")) {
        let shared = hex::decode(fixture["shared_secret"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let local = hex::decode(fixture["local_salt"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let peer = hex::decode(fixture["peer_salt"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = derive_from_shared_secret(
            &shared,
            fixture["connect_tag"].as_str().unwrap(),
            &local,
            &peer,
        )
        .unwrap();
        assert_eq!(hex::encode(*key), fixture["key"].as_str().unwrap());
    }
    for fixture in fixtures(include_str!("fixtures/openssl-mutual-auth.json")) {
        let secret =
            p256::SecretKey::from_slice(&hex::decode(fixture["secret"].as_str().unwrap()).unwrap())
                .unwrap();
        let local = hex::decode(fixture["local_salt"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let auth =
            MutualAuthentication::with_key(secret, fixture["connect_tag"].as_str().unwrap(), local)
                .unwrap();
        let peer = fixture["peer_pem"].as_str().unwrap();
        let salt = fixture["peer_salt"].as_str().unwrap();
        assert_eq!(
            hex::encode(*auth.derive_key(peer, salt).unwrap()),
            fixture["key"].as_str().unwrap()
        );
        assert!(auth.derive_key("invalid PEM", salt).is_err());
        assert!(auth.derive_key(peer, "AA==").is_err());
    }
}

#[cfg_attr(test, test)]
fn allocation_handoff_preserves_secrets_and_validates_targets() {
    use pcoip_rs::broker::{AllocationOutcome, Response};
    let target = "<target><ip-address>192.0.2.10</ip-address><hostname>desktop.test</hostname><sni>desktop.test</sni><port>4172</port><session-id>opaque-session</session-id><connect-tag>secret-tag</connect-tag><certificate>opaque-certificate</certificate></target>";
    let response = |result: &str, content: &str| {
        Response::parse(format!(
        "<pcoip-client version=\"2.2\"><allocate-resource-resp><result-id>{result}</result-id>{content}</allocate-resource-resp></pcoip-client>"
    )).unwrap()
    };
    let AllocationOutcome::Ready(parsed) =
        response("ALLOC_SUCCESSFUL", target).allocation().unwrap()
    else {
        panic!("missing handoff")
    };
    assert_eq!(parsed.port, 4172);
    assert_eq!(&*parsed.session_id, "opaque-session");
    assert_eq!(&*parsed.connect_tag, "secret-tag");
    assert_eq!(&*parsed.xml, target);
    for flag in [
        "<use-broker-address-as-target/>",
        "<use-broker-address-as-target>false</use-broker-address-as-target>",
    ] {
        let content = target.replace("</target>", &format!("{flag}</target>"));
        let AllocationOutcome::Ready(mut parsed) =
            response("ALLOC_SUCCESSFUL", &content).allocation().unwrap()
        else {
            panic!("missing routed target")
        };
        assert!(parsed.use_broker_address);
        parsed.route_via_broker("198.51.100.4");
        assert_eq!(parsed.ip_address, "198.51.100.4");
        assert_eq!(parsed.port, 4172);
    }
    let AllocationOutcome::Ready(parsed) = response(
        "ALLOC_SUCCESSFUL",
        &format!("{target}<alternate-targets/><gateway-ticket-info/>"),
    )
    .allocation()
    .unwrap() else {
        panic!("empty optional route must not hide a direct target")
    };
    assert!(!parsed.use_broker_address);
    assert!(matches!(
        response("ALLOC_PENDING_TRY_AGAIN", "")
            .allocation()
            .unwrap(),
        AllocationOutcome::PendingRetry
    ));
    assert!(matches!(
        response(
            "ALLOC_PENDING_AUTHENTICATION",
            "<authenticate-session method=\"password\"/>"
        )
        .allocation()
        .unwrap(),
        AllocationOutcome::PendingAuthentication(_)
    ));
    for challenge in [
        "",
        "<authenticate-session method=\"dialog\"/>",
        "<authenticate-session method=\"password\" encrypt=\"maybe\"/>",
    ] {
        assert!(
            response("ALLOC_PENDING_AUTHENTICATION", challenge)
                .allocation()
                .is_err()
        );
    }
    assert!(matches!(
        response("ALLOC_FAILED_NO_LICENSE", "")
            .allocation()
            .unwrap(),
        AllocationOutcome::Failed(_)
    ));
    for invalid in [
        target.replace("4172", "65536"),
        target.replace("secret-tag", ""),
        format!("{target}<gateways><gateway/></gateways>"),
        format!(
            "{target}<alternate-targets><alternate-target><ip-address/><hostname/><sni/><port/></alternate-target></alternate-targets>"
        ),
        format!(
            "{target}<gateway-ticket-info><gateway-ticket/><gt-creation-time/><gt-expiry-time/></gateway-ticket-info>"
        ),
        format!("{target}<provision-info/>"),
        format!("{target}<alternate-targets route=\"opaque\"/>"),
        format!("{target}<gateway-ticket-info route=\"opaque\"/>"),
        format!("{target}<protocol>RDP</protocol>"),
    ] {
        assert!(response("ALLOC_SUCCESSFUL", &invalid).allocation().is_err());
    }
    // Native first_node semantics: the first duplicate wins.
    for first_wins in [
        target.replace("<port>", "<port>1</port><port>"),
        format!("{target}{}", target.replace("192.0.2.10", "192.0.2.99")),
    ] {
        let AllocationOutcome::Ready(ready) = response("ALLOC_SUCCESSFUL", &first_wins)
            .allocation()
            .unwrap()
        else {
            panic!("expected ready allocation");
        };
        assert_eq!(ready.ip_address, "192.0.2.10");
    }
    assert!(response("ALLOC_SUCCESSFUL", "").allocation().is_err());
    assert!(response("UNRECOGNIZED", target).allocation().is_err());
}

#[cfg_attr(test, test)]
fn session_http_reassembly_bounds_and_coalesced_binary_frames() {
    use pcoip_rs::{secure_frame, session_http, signaling};
    let message = session_http::reject().unwrap();
    for split in 0..message.len() {
        assert!(session_http::decode(&message[..split]).unwrap().is_none());
    }
    let (_, consumed) = session_http::decode(&message).unwrap().unwrap();
    assert_eq!(consumed, message.len());
    let binary = secure_frame::encode(
        &signaling::encode_control(signaling::MessageType::Ping, None).unwrap(),
    )
    .unwrap();
    let joined = [message.as_slice(), binary.as_slice()].concat();
    let (_, used) = session_http::decode(&joined).unwrap().unwrap();
    assert_eq!(
        secure_frame::decode(&joined[used..]).unwrap().unwrap().1,
        binary.len()
    );
    for header in [
        "Content-Length: 20\r\nContent-Length: 20",
        "Content-Length: -1",
        "Content-Length: 9000",
        // Native scnet_recv_pkt frames by Content-Length only; Transfer-Encoding
        // is not consulted, so it is no longer a rejection case.
    ] {
        assert!(
            session_http::decode(format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n").as_bytes())
                .is_err()
        );
    }
    assert!(session_http::decode(&vec![b'X'; 1025]).is_err());
}

#[cfg_attr(test, test)]
fn version_signatures_authenticate_negotiation_and_intermediaries() {
    use pcoip_rs::session_version::VersionReply;
    use sha2::{Digest, Sha256};
    let requested = hex::encode(Sha256::digest(b"session-secret1.0gateway.test1.1"));
    let negotiated = hex::encode(Sha256::digest(b"session-secret1.01.1gateway.test1.1"));
    let xml = format!(
        "<PCOIP><VERSION><NEGOTIATION requested=\"1.0\" version=\"1.1\"><MITM><HELLO name=\"gateway.test\" version=\"1.1\" /></MITM></NEGOTIATION><SIGNATURES><REQUESTED>{requested}</REQUESTED><NEGOTIATED>{negotiated}</NEGOTIATED></SIGNATURES></VERSION></PCOIP>"
    );
    let native: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-version-signatures.json")).unwrap();
    for fixture in native["fixtures"].as_array().unwrap() {
        let mitm = fixture["intermediaries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                format!(
                    "<HELLO name=\"{}\" version=\"{}\" />",
                    i["name"].as_str().unwrap(),
                    i["version"].as_str().unwrap()
                )
            })
            .collect::<String>();
        let wire = format!(
            "<PCOIP><VERSION><NEGOTIATION requested=\"{}\" version=\"{}\"><MITM>{mitm}</MITM></NEGOTIATION><SIGNATURES><REQUESTED>{}</REQUESTED><NEGOTIATED>{}</NEGOTIATED></SIGNATURES></VERSION></PCOIP>",
            fixture["requested"].as_str().unwrap(),
            fixture["negotiated"].as_str().unwrap(),
            fixture["requested_signature"].as_str().unwrap(),
            fixture["negotiated_signature"].as_str().unwrap()
        );
        VersionReply::parse_legacy(&wire)
            .unwrap()
            .verify(
                fixture["connect_tag"].as_str().unwrap(),
                fixture["requested"].as_str().unwrap(),
            )
            .unwrap();
    }
    let reply = VersionReply::parse_legacy(&xml).unwrap();
    reply.verify("session-secret", "1.0").unwrap();
    assert!(reply.verify("wrong-secret", "1.0").is_err());
    assert!(reply.verify("session-secret", "1.1").is_err());
    let tampered = xml.replace("gateway.test", "attacker.test");
    assert!(
        VersionReply::parse_legacy(&tampered)
            .unwrap()
            .verify("session-secret", "1.0")
            .is_err()
    );
    let modern = xml.replace("</VERSION>", "<SECURITY /></VERSION>");
    assert!(VersionReply::parse_legacy(&modern).is_err());
    let duplicated = xml.replace("<NEGOTIATED>", "<REQUESTED>00</REQUESTED><NEGOTIATED>");
    assert!(VersionReply::parse_legacy(&duplicated).is_err());
}

#[cfg_attr(test, test)]
fn data_encryption_matches_arm64_headers_nonce_padding_and_receiver_window() {
    use pcoip_rs::data_crypto::{Receiver, Sender};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-data-encryption.json")).unwrap();
    for item in fixture["fixtures"].as_array().unwrap() {
        let key: [u8; 32] = hex::decode(item["key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let iv = hex::decode(item["iv"].as_str().unwrap()).unwrap();
        let words = [
            u32::from_be_bytes(iv[..4].try_into().unwrap()),
            u32::from_be_bytes(iv[4..].try_into().unwrap()),
        ];
        let salt = item["salt"].as_u64().unwrap() as u32;
        let spi = item["spi"].as_u64().unwrap() as u32;
        let seq = item["sequence"].as_u64().unwrap() as u32;
        let payload = hex::decode(item["payload"].as_str().unwrap()).unwrap();
        let expected = hex::decode(item["packet"].as_str().unwrap()).unwrap();
        let mut sender = Sender::new(key, salt, spi, seq, words).unwrap();
        let packet = sender.encrypt(&payload).unwrap();
        assert_eq!(packet, expected);
        let second = sender.encrypt(&payload).unwrap();
        let next = item["next_state"].as_array().unwrap();
        assert_eq!(
            &second[4..8],
            &(next[0].as_u64().unwrap() as u32).to_be_bytes()
        );
        assert_eq!(
            &second[8..12],
            &(next[1].as_u64().unwrap() as u32).to_be_bytes()
        );
        assert_eq!(
            &second[12..16],
            &(next[2].as_u64().unwrap() as u32).to_be_bytes()
        );
        let mut receiver = Receiver::new(key, salt, spi).unwrap();
        let mut bad = packet.clone();
        let end = bad.len() - 1;
        bad[end] ^= 1;
        assert!(receiver.decrypt(&bad).is_err());
        assert_eq!(&*receiver.decrypt(&packet).unwrap(), &payload);
        assert_eq!(&*receiver.decrypt(&packet).unwrap(), &payload);
        assert_eq!(&*receiver.decrypt(&second).unwrap(), &payload);
        let mut reordered = Receiver::new(key, salt, spi).unwrap();
        reordered.decrypt(&second).unwrap();
        reordered.decrypt(&packet).unwrap();
        assert_eq!(&*reordered.decrypt(&packet).unwrap(), &payload);
    }
}

#[cfg_attr(test, test)]
fn video_access_units_match_independent_ffmpeg_fixture_and_reject_bad_streams() {
    use pcoip_rs::video::{Frame, access_units, annex_b_nals};
    let bytes = include_bytes!("fixtures/video/baseline-320x180.h264");
    let nals = annex_b_nals(bytes).unwrap();
    let units = access_units(&nals).unwrap();
    assert_eq!(units.len(), 60);
    assert_eq!(
        units
            .iter()
            .filter(|u| u.iter().any(|n| n[0] & 31 == 5))
            .count(),
        2
    );
    let without_aud: Vec<_> = nals.iter().copied().filter(|n| n[0] & 31 != 9).collect();
    assert_eq!(
        access_units(&without_aud)
            .unwrap()
            .iter()
            .filter(|u| u.iter().any(|n| matches!(n[0] & 31, 1 | 5)))
            .count(),
        60
    );
    for bad in [
        &[][..],
        &[0, 0, 1][..],
        &[1, 0, 0, 1, 0x65, 0x80][..],
        &[0, 0, 1, 0xe5, 0x80][..],
    ] {
        assert!(annex_b_nals(bad).is_err());
    }
    assert!(access_units(&[&[0x65, 0x80], &[0x61, 0]]).is_err());
    assert!(access_units(&[&[0x62, 0x80]]).is_err());
    assert!(
        Frame {
            width: 2,
            height: 2,
            pixels: vec![0; 3],
            surface: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        Frame {
            width: 0,
            height: 2,
            pixels: Vec::new(),
            surface: None,
        }
        .validate()
        .is_err()
    );
}

#[cfg_attr(test, test)]
fn input_state_releases_held_keys_and_normalizes_pointer_with_pixel_deltas() {
    use pcoip_rs::input::{AbsolutePointer, KeyboardState};
    let mut keyboard = KeyboardState::default();
    let pressed = keyboard.event(10, 0x1e, true, false).unwrap();
    assert_eq!(pressed[16], 1);
    assert!(keyboard.event(11, 0x1e, true, false).is_none());
    keyboard.event(12, 0x11d, true, false).unwrap();
    let released = keyboard.release_all(13);
    assert_eq!(released.len(), 2);
    assert!(released.iter().all(|r| r[16] == 0));
    assert!(keyboard.release_all(14).is_empty());
    assert!(keyboard.event(15, 0x1e, false, false).is_none());
    let mut pointer = AbsolutePointer::default();
    let first = pointer.event(20, [100, 50], [200, 100], 0, 1).unwrap();
    assert_eq!(&first[8..12], &[0x7f, 0xff, 0x7f, 0xff]);
    assert_eq!(&first[12..16], &[0, 0, 0, 0]);
    let next = pointer.event(21, [90, 60], [200, 100], -1, 0).unwrap();
    assert_eq!(&next[12..18], &[0xff, 0xf6, 0, 10, 0xff, 0xff]);
    assert_eq!(&next[18..], &[0, 5]);
    assert!(pointer.event(22, [200, 0], [200, 100], 0, 0).is_err());
}

#[cfg_attr(test, test)]
fn sar_reassembly_accepts_native_fragments_and_resets_on_missing_start() {
    use pcoip_rs::segmentation::{Reassembler, segment};
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-sar.json")).unwrap();
    for item in fixtures["fixtures"].as_array().unwrap() {
        let mut reassembler = Reassembler::default();
        let mut complete = None;
        for packet in item["packets"].as_array().unwrap() {
            let packet = hex::decode(packet.as_str().unwrap()).unwrap();
            if let Some(value) = reassembler.push(&packet[4..]).unwrap() {
                assert!(complete.is_none());
                complete = Some(value);
            }
        }
        assert_eq!(
            complete.unwrap(),
            hex::decode(item["payload"].as_str().unwrap()).unwrap()
        );
    }
    let fragments = segment(&[7; 100], &[], 40, 0).unwrap();
    let mut reassembler = Reassembler::default();
    assert!(reassembler.push(&fragments[1]).is_err());
    reassembler.push(&fragments[0]).unwrap();
    let mut wrong = fragments[1].clone();
    wrong[3] ^= 1;
    assert!(reassembler.push(&wrong).is_err());
    assert!(reassembler.push(&fragments[1]).is_err());
    for fragment in &fragments {
        reassembler.push(fragment).unwrap();
    }
}

#[cfg_attr(test, test)]
fn verification_token_binds_session_and_both_points_like_original_arm64() {
    use pcoip_rs::mutual_auth::verification_token;
    let native: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-verification-token.json")).unwrap();
    for item in native["fixtures"].as_array().unwrap() {
        let decode = |field: &str| hex::decode(item[field].as_str().unwrap()).unwrap();
        let key = decode("key").try_into().unwrap();
        let salt = decode("xor_salt").try_into().unwrap();
        let session = decode("session_id").try_into().unwrap();
        let own = decode("local_point");
        let peer = decode("peer_point");
        assert_eq!(
            verification_token(&key, &salt, &session, &own, &peer).unwrap(),
            item["token"].as_str().unwrap()
        );
        let mut wrong_session = session;
        wrong_session[0] ^= 1;
        assert_ne!(
            verification_token(&key, &salt, &wrong_session, &own, &peer).unwrap(),
            item["token"].as_str().unwrap()
        );
        assert_ne!(
            verification_token(&key, &salt, &session, &own, &own).unwrap(),
            item["token"].as_str().unwrap()
        );
    }
}

#[cfg_attr(test, test)]
fn janus_identity_matches_original_arm64() {
    use pcoip_rs::session_identity::JanusIdentity;
    for f in fixtures(include_str!("fixtures/arm64-janus.json")) {
        let identity = JanusIdentity::parse(f["tag"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(identity.session_id), f["session_id"]);
        assert_eq!(hex::encode(*identity.scramble), f["scramble"]);
        assert_eq!(identity.flags as u64, f["flags"].as_u64().unwrap());
        assert_eq!(identity.janus_compatible, f["status"] == 0);
    }
    for invalid in ["", "SCS1", &"SCS1!".repeat(21), &"é".repeat(104)] {
        assert!(JanusIdentity::parse(invalid).is_err());
    }
}

#[cfg_attr(test, test)]
fn authenticated_stream_handles_fragmentation_and_rejects_peer_tampering() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use p256::{SecretKey, elliptic_curve::sec1::ToEncodedPoint};
    use pcoip_rs::{
        mutual_auth::{MutualAuthentication, verification_token},
        session_handshake::{PendingAuthentication, SignalingStream},
        session_http::Hello,
    };
    use sha2::{Digest, Sha256};
    let client_secret = SecretKey::from_slice(&[1; 32]).unwrap();
    let peer_secret = SecretKey::from_slice(&[2; 32]).unwrap();
    let client_point = client_secret.public_key().to_encoded_point(false);
    let peer_point = peer_secret.public_key().to_encoded_point(false);
    let client_salt = [3; 16];
    let peer_salt = [4; 16];
    let request = Hello {
        version: "1.0",
        session_id: [5; 8],
        hash_session_id: false,
        server_thumbprint: [6; 32],
        server_name: "desktop.test",
        connect_tag: "session-secret",
        spi: 256,
    };
    let make_client = || {
        MutualAuthentication::with_key(client_secret.clone(), request.connect_tag, client_salt)
            .unwrap()
    };
    let peer = MutualAuthentication::with_key(peer_secret, request.connect_tag, peer_salt).unwrap();
    let client = make_client();
    let client_pem = client.public_key_pem().unwrap();
    let peer_pem = peer.public_key_pem().unwrap();
    let key = peer.derive_key(&client_pem, &client.salt_base64()).unwrap();
    let xor = std::array::from_fn(|i| client_salt[i] ^ peer_salt[i]);
    let token = verification_token(
        &key,
        &xor,
        &request.session_id,
        client_point.as_bytes(),
        peer_point.as_bytes(),
    )
    .unwrap();
    let requested = hex::encode(Sha256::digest(b"session-secret1.0"));
    let negotiated = hex::encode(Sha256::digest(b"session-secret1.01.1"));
    let xml = format!(
        "<PCOIP><VERSION><NEGOTIATION requested=\"1.0\" version=\"1.1\"/><SIGNATURES><REQUESTED>{requested}</REQUESTED><NEGOTIATED>{negotiated}</NEGOTIATED></SIGNATURES><SECURITY salt=\"{}\" public_key=\"{}\" signed_nonce=\"{token}\"/></VERSION></PCOIP>",
        STANDARD.encode(peer_salt),
        broker::escape(&peer_pem)
    );
    let (pending, hello) = PendingAuthentication::new(&request, Some(client)).unwrap();
    assert!(session_http_contains_security(&hello));
    let binary = pcoip_rs::secure_frame::encode(
        &signaling::encode_control(MessageType::Ping, None).unwrap(),
    )
    .unwrap();
    let mut wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}",
        xml.len()
    )
    .into_bytes();
    wire.extend_from_slice(&binary);
    let mut stream = SignalingStream::default();
    for chunk in wire.chunks(7) {
        stream.push(chunk).unwrap();
    }
    let message = stream.next_message().unwrap().unwrap();
    let authenticated = pending
        .finish(std::str::from_utf8(&message).unwrap())
        .unwrap();
    assert_eq!(**authenticated.wrapping_key.as_ref().unwrap(), *key);
    assert_eq!(authenticated.negotiated_version, "1.1");
    stream.switch_to_binary(&authenticated).unwrap();
    let message = stream.next_message().unwrap().unwrap();
    assert_eq!(signaling::decode(&message).unwrap().kind, MessageType::Ping);
    assert!(stream.next_message().unwrap().is_none());
    assert!(stream.switch_to_binary(&authenticated).is_err());
    for tampered in [
        xml.replace(&token, &STANDARD.encode([0; 32])),
        xml.replace(&requested, &"0".repeat(64)),
        xml.replace("<SECURITY", "<DISABLED"),
    ] {
        let (pending, _) = PendingAuthentication::new(&request, Some(make_client())).unwrap();
        assert!(pending.finish(&tampered).is_err());
    }
    let mut stream = SignalingStream::default();
    assert!(stream.push(&[0; 16385]).is_err());
    assert!(stream.push(b"HTTP").is_err());
}
fn session_http_contains_security(hello: &[u8]) -> bool {
    pcoip_rs::session_http::decode(hello)
        .unwrap()
        .unwrap()
        .0
        .contains("<SECURITY")
}

#[cfg_attr(test, test)]
fn endpoint_advertisement_matches_original_protobuf_serializer() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-endpoint.json")).unwrap();
    assert_eq!(
        hex::encode(pcoip_rs::endpoint::macos_arm64("Rust PCoIP", [0, 1, 0], 1).unwrap()),
        fixture["hex"]
    );
    assert!(pcoip_rs::endpoint::macos_arm64("", [0, 1, 0], 1).is_err());
    assert!(pcoip_rs::endpoint::macos_arm64("Rust", [0, 1, 0], 0).is_err());
}
