//! Broker protocol 2.1 password requests (BrokerClient
//! PCoIPBrokerPasswordAuthenticationRequestV21 0xfef6c and
//! PasswordAuthenticationSessionResponseV21 0xf80dc, static reads).
use pcoip_rs::broker::{Version, envelope, password_v21};

#[test]
fn v21_password_request_matches_native_layout() {
    let body = password_v21("user<1>", "corp&net", "p\"w'<>&");
    assert_eq!(
        body.as_str(),
        "<authenticate method=\"password\">\r\n\
         <username>user&lt;1&gt;</username>\r\n\
         <password>p&quot;w&apos;&lt;&gt;&amp;</password>\r\n\
         <domain>corp&amp;net</domain>\r\n\
         </authenticate>\r\n"
    );
    let wrapped = envelope(Version::V21, &body);
    assert!(wrapped.contains("<pcoip-client version=\"2.1\">"));
}

/// BrokerResponseResult::parse 0x121c10: the result code is nested in <result>.
#[test]
fn authenticate_result_is_read_from_result_element() {
    use pcoip_rs::broker::Response;
    let nested = Response::parse(
        "<pcoip-client version=\"2.1\"><authenticate-resp method=\"password\"><result>\
         <result-id>AUTH_SUCCESSFUL_AND_COMPLETE</result-id><result-str>ok</result-str>\
         </result></authenticate-resp></pcoip-client>"
            .to_owned(),
    )
    .unwrap();
    assert_eq!(
        nested.result_id("authenticate-resp").unwrap(),
        "AUTH_SUCCESSFUL_AND_COMPLETE"
    );
    let flat = Response::parse(
        "<pcoip-client version=\"2.2\"><authenticate-resp>\
         <result-id>AUTH_FAILED_UNKNOWN_USERNAME_OR_PASSWORD</result-id></authenticate-resp></pcoip-client>"
            .to_owned(),
    )
    .unwrap();
    assert_eq!(
        flat.result_id("authenticate-resp").unwrap(),
        "AUTH_FAILED_UNKNOWN_USERNAME_OR_PASSWORD"
    );
}

fn response(body: &str) -> pcoip_rs::broker::Response {
    pcoip_rs::broker::Response::parse(format!(
        "<pcoip-client version=\"2.1\">{body}</pcoip-client>"
    ))
    .unwrap()
}

/// Allocation parsers 0x10c71c/0x10e49c use BrokerResponseResult::parseOrThrow.
#[test]
fn allocation_result_is_read_from_result_element() {
    use pcoip_rs::broker::AllocationOutcome;
    let pending = response(
        "<allocate-resource-resp><result><result-id>ALLOC_PENDING_TRY_AGAIN</result-id>\
         <result-str>wait</result-str></result></allocate-resource-resp>",
    );
    assert!(matches!(
        pending.allocation().unwrap(),
        AllocationOutcome::PendingRetry
    ));
    let refused = response(
        "<allocate-resource-resp><result><result-id>ALLOC_FAILED_SOMETHING</result-id>\
         </result></allocate-resource-resp>",
    );
    assert!(matches!(
        refused.allocation().unwrap(),
        AllocationOutcome::Failed(code) if code == "ALLOC_FAILED_SOMETHING"
    ));
}

/// parseResponse 0xe653c dispatches <error-resp>; its code is reported.
#[test]
fn error_response_reports_broker_code() {
    let error = response(
        "<error-resp><result><result-id>ERROR_SESSION_EXPIRED</result-id></result>\
         <err-detail>private detail</err-detail></error-resp>",
    );
    assert!(matches!(
        error.result_id("authenticate-resp"),
        Err(pcoip_rs::Error::Broker(code)) if code == "ERROR_SESSION_EXPIRED"
    ));
    let odd =
        response("<error-resp><result><result-id>not a code</result-id></result></error-resp>");
    assert!(matches!(odd.resources(), Err(pcoip_rs::Error::Invalid(_))));
}

/// rapidxml first_node semantics and Resource::parse 0x1191b8 empty values.
#[test]
fn resource_list_matches_native_leniency() {
    let list = response(
        "<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result>\
         <resource><resource-name>Desk</resource-name><resource-name>dup</resource-name>\
         <resource-id></resource-id><resource-type>DESKTOP</resource-type>\
         <protocols><protocol>PCOIP</protocol></protocols></resource></get-resource-list-resp>",
    );
    let resources = list.resources().unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].name, "Desk");
    assert_eq!(resources[0].id, "");
    assert_eq!(resources[0].protocols, ["PCOIP"]);
    let missing = response(
        "<get-resource-list-resp><result><result-id>LIST_SUCCESSFUL</result-id></result>\
         <resource><resource-name>Desk</resource-name></resource></get-resource-list-resp>",
    );
    assert!(missing.resources().is_err());
}

/// PCoIPBrokerDialogAuthenticationRequestV21 0xfddf4 layout.
#[test]
fn v21_dialog_request_layout() {
    use pcoip_rs::broker::{DialogAnswer, dialog_v21};
    use zeroize::Zeroizing;
    let body = dialog_v21(
        &[DialogAnswer {
            id: "otp".into(),
            text: Zeroizing::new("12<3".into()),
        }],
        "ok",
    );
    assert_eq!(
        body.as_str(),
        "<authenticate method=\"dialog\">\r\n<fields>\r\n<field>\r\n<id>otp</id>\r\n\
         <text do-not-log=\"true\">12&lt;3</text>\r\n</field>\r\n</fields>\r\n\
         <button-id>ok</button-id>\r\n</authenticate>\r\n"
    );
    assert_eq!(
        dialog_v21(&[], "cancel").as_str(),
        "<authenticate method=\"dialog\">\r\n<button-id>cancel</button-id>\r\n</authenticate>\r\n"
    );
}

/// Target 0x111d24: use-broker-address-as-target is a presence-only child.
#[test]
fn broker_address_target_routes_via_broker() {
    use pcoip_rs::broker::AllocationOutcome;
    let target = |extra: &str| {
        response(&format!(
            "<allocate-resource-resp><result><result-id>ALLOC_SUCCESSFUL</result-id></result>\
             <target><ip-address>10.0.0.5</ip-address><hostname>agent</hostname>\
             <sni>pcoip-default-sg-sni</sni><port>4172</port><session-id>s</session-id>\
             <connect-tag>t</connect-tag>{extra}</target></allocate-resource-resp>"
        ))
        .allocation()
        .unwrap()
    };
    for (extra, expected) in [
        ("", "10.0.0.5"),
        ("<use-broker-address-as-target/>", "198.51.100.4"),
        (
            "<use-broker-address-as-target>false</use-broker-address-as-target>",
            "198.51.100.4",
        ),
    ] {
        let AllocationOutcome::Ready(mut ready) = target(extra) else {
            panic!("expected ready allocation");
        };
        ready.route_via_broker("198.51.100.4");
        assert_eq!(ready.ip_address, expected, "{extra}");
        assert_eq!(ready.sni, "pcoip-default-sg-sni");
        assert_eq!(ready.port, 4172);
    }
}
