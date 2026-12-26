//! XML request bodies recovered from the ARM64 BrokerClient framework.
use crate::{Error, Result, crypto};
use std::fmt::Write;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V21,
    V22,
}
impl Version {
    pub fn wire(self) -> &'static str {
        match self {
            Self::V21 => "2.1",
            Self::V22 => "2.2",
        }
    }
}

/// Native BrokerClient bye serializer at 0xfc02c.
pub fn bye() -> &'static str {
    "<bye/>\r\n"
}
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub product_name: String,
    pub product_version: String,
    pub platform: String,
    pub locale: String,
    pub hostname: String,
    pub serial_number: String,
    pub server_ip: String,
    pub server_hostname: String,
}
#[derive(Debug, Clone, Copy, Default)]
pub struct Capabilities {
    pub oauth: bool,
    pub smartcard: bool,
}

pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}
fn element(out: &mut String, tag: &str, value: &str) {
    write!(out, "<{tag}>{}</{tag}>\r\n", escape(value)).unwrap();
}
pub fn envelope(version: Version, body: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<pcoip-client version=\"{}\">\r\n{body}</pcoip-client>\r\n",
        version.wire()
    ))
}
pub fn hello(info: &ClientInfo, version: Version, caps: Capabilities) -> String {
    let mut xml = String::from("<hello>\r\n<client-info>\r\n");
    for (tag, value) in [
        ("product-name", &info.product_name),
        ("product-version", &info.product_version),
        ("platform", &info.platform),
        ("locale", &info.locale),
        ("hostname", &info.hostname),
        ("serial-number", &info.serial_number),
        ("device-name", &info.hostname),
        ("pcoip-unique-id", &info.serial_number),
    ] {
        element(&mut xml, tag, value);
    }
    xml.push_str("</client-info>\r\n<caps>\r\n");
    if caps.oauth {
        element(&mut xml, "cap", "CAP_OAUTH_PKCE_AUTHENTICATION");
        if version != Version::V21 {
            element(&mut xml, "cap", "CAP_OIDC_ID_AUTHENTICATION");
        }
    }
    if caps.smartcard {
        element(&mut xml, "cap", "CAP_SMART_CARD");
    }
    for cap in [
        "CAP_DISCLAIMER_AUTHENTICATION",
        "CAP_NO_AUTHENTICATION",
        "CAP_DIALOG_AUTHENTICATION",
        "CAP_ALTERNATE_PROVISIONING",
        "CAP_GATEWAY_PROVISIONING",
    ] {
        element(&mut xml, "cap", cap);
    }
    xml.push_str("</caps>\r\n<server-address>\r\n");
    element(&mut xml, "ip-address", &info.server_ip);
    element(&mut xml, "hostname", &info.server_hostname);
    xml.push_str("</server-address>\r\n</hello>\r\n");
    xml
}
pub fn resources() -> &'static str {
    "<get-resource-list>\r\n<protocols>\r\n<protocol>PCOIP</protocol>\r\n</protocols>\r\n<resource-types>\r\n<resource-type>DESKTOP</resource-type>\r\n</resource-types>\r\n</get-resource-list>\r\n"
}
/// Native Broker serializer0xfc17c: plaintext choice inside verified HTTPS.
pub fn disclaimer(accepted: bool) -> String {
    format!(
        "<authenticate method=\"disclaimer\">\r\n<accept>{}</accept>\r\n</authenticate>\r\n",
        if accepted {
            "DISCLAIMER_ACCEPTED"
        } else {
            "DISCLAIMER_REJECTED"
        }
    )
}
pub struct Allocation<'a> {
    pub resource_id: &'a str,
    pub timezone: &'a str,
    pub client_ip: &'a str,
    pub mac_address: &'a str,
}
pub fn allocate(request: &Allocation<'_>) -> String {
    let mut xml = String::from("<allocate-resource>\r\n");
    if !request.resource_id.is_empty() {
        element(&mut xml, "resource-id", request.resource_id);
    }
    element(&mut xml, "protocol", "PCOIP");
    xml.push_str("<client-info>\r\n");
    if !request.timezone.is_empty() {
        element(&mut xml, "time-zone-windows", request.timezone);
    }
    element(&mut xml, "ip-address", request.client_ip);
    element(&mut xml, "mac-address", request.mac_address);
    xml.push_str("</client-info>\r\n</allocate-resource>\r\n");
    xml
}
/// Native 0xf7f54/0xf8c6c: agent credentials are inside allocation, not
/// a second broker authenticate command. Password XML includes trailing CRLF.
pub fn allocation_password_blob(password: &str) -> Zeroizing<String> {
    let mut xml = password_blob(password);
    xml.push_str("\r\n");
    xml
}
pub fn allocate_password(
    request: &Allocation<'_>,
    username: &str,
    domain: &str,
    password: &str,
    encrypted: Option<&crypto::Envelope>,
) -> Zeroizing<String> {
    // Native pending-auth constructor 0xfb4f0 leaves resource-id empty: the
    // broker already owns the pending allocation being continued here.
    let mut xml = Zeroizing::new(allocate(&Allocation {
        resource_id: "",
        timezone: request.timezone,
        client_ip: request.client_ip,
        mac_address: request.mac_address,
    }));
    let prefix_len = xml.len() - "</allocate-resource>\r\n".len();
    xml.truncate(prefix_len);
    xml.push_str("<authenticate-session-resp method=\"password\">\r\n");
    element(&mut xml, "username", username);
    if let Some(encrypted) = encrypted {
        element(
            &mut xml,
            "authentication-blob",
            &encrypted.authentication_blob,
        );
        element(
            &mut xml,
            "session-encryption-key",
            &encrypted.session_encryption_key,
        );
    } else {
        xml.push_str(&allocation_password_blob(password));
    }
    element(&mut xml, "domain", domain);
    xml.push_str("</authenticate-session-resp>\r\n</allocate-resource>\r\n");
    xml
}
pub fn password_blob(password: &str) -> Zeroizing<String> {
    {
        let escaped = Zeroizing::new(escape(password));
        Zeroizing::new(format!("<password>{}</password>", *escaped))
    }
}
/// Native PCoIPBrokerPasswordAuthenticationRequestV21 0xfef6c: plaintext
/// credentials inside verified HTTPS; html_encode'd username, password, domain.
pub fn password_v21(username: &str, domain: &str, password: &str) -> Zeroizing<String> {
    let mut xml = Zeroizing::new(String::from("<authenticate method=\"password\">\r\n"));
    element(&mut xml, "username", username);
    xml.push_str(&password_blob(password));
    xml.push_str("\r\n");
    element(&mut xml, "domain", domain);
    xml.push_str("</authenticate>\r\n");
    xml
}
pub fn password_v22(
    username: &str,
    domain: &str,
    encrypted: &crypto::Envelope,
) -> Zeroizing<String> {
    let mut xml = Zeroizing::new(String::from("<authenticate method=\"password\">\r\n"));
    element(&mut xml, "username", username);
    element(&mut xml, "domain", domain);
    element(
        &mut xml,
        "authentication-blob",
        &encrypted.authentication_blob,
    );
    element(
        &mut xml,
        "session-encryption-key",
        &encrypted.session_encryption_key,
    );
    xml.push_str("</authenticate>\r\n");
    xml
}

/// Server-defined authentication UI (BrokerClient 0x1038b8). No Debug:
/// defaults and read-only fields can contain confidential information.
pub struct DialogField {
    pub id: String,
    pub label: String,
    pub value: Zeroizing<String>,
    pub hidden: bool,
    pub read_only: bool,
    pub do_not_log: bool,
}
pub struct DialogButton {
    pub id: String,
    pub label: String,
    pub is_default: bool,
}
pub struct DialogChallenge {
    pub prompt: String,
    pub error_text: String,
    pub fields: Vec<DialogField>,
    pub buttons: Vec<DialogButton>,
}
pub struct DialogAnswer {
    pub id: String,
    pub text: Zeroizing<String>,
}
/// Evidence: BrokerClient 0x1026a4. Treat all submitted values as confidential,
/// including fields the server did not explicitly mark do-not-log.
pub fn dialog_blob(fields: &[DialogAnswer], button_id: &str) -> Zeroizing<String> {
    let mut xml = Zeroizing::new(String::from("<fields>\r\n"));
    for field in fields {
        xml.push_str("<field>\r\n");
        element(&mut xml, "id", &field.id);
        let escaped = Zeroizing::new(escape(&field.text));
        write!(xml, "<text do-not-log=\"true\">{}</text>\r\n", *escaped).unwrap();
        xml.push_str("</field>\r\n");
    }
    xml.push_str("</fields>\r\n");
    element(&mut xml, "button-id", button_id);
    xml
}
/// Evidence: BrokerClient PCoIPBrokerDialogAuthenticationRequestV21 0xfddf4:
/// plaintext inside verified HTTPS; <fields> omitted when there are none.
/// Values are always marked do-not-log, as in `dialog_blob`.
pub fn dialog_v21(fields: &[DialogAnswer], button_id: &str) -> Zeroizing<String> {
    let mut xml = Zeroizing::new(String::from("<authenticate method=\"dialog\">\r\n"));
    if fields.is_empty() {
        element(&mut xml, "button-id", button_id);
    } else {
        xml.push_str(&dialog_blob(fields, button_id));
    }
    xml.push_str("</authenticate>\r\n");
    xml
}
/// Evidence: BrokerClient 0x102ea0; same V2.2 encrypted envelope as password.
pub fn dialog_v22(encrypted: &crypto::Envelope) -> Zeroizing<String> {
    let mut xml = Zeroizing::new(String::from("<authenticate method=\"dialog\">\r\n"));
    element(
        &mut xml,
        "authentication-blob",
        &encrypted.authentication_blob,
    );
    element(
        &mut xml,
        "session-encryption-key",
        &encrypted.session_encryption_key,
    );
    xml.push_str("</authenticate>\r\n");
    xml
}

/// Parsed response with no Debug implementation: responses can carry session credentials.
pub struct Response {
    xml: Zeroizing<String>,
}
impl Response {
    pub fn authentication_methods(&self, response_tag: &str) -> Result<Option<Vec<String>>> {
        let doc = self.document();
        let body = one_child(doc.root_element(), response_tag)?
            .ok_or(Error::Invalid("missing requested broker response"))?;
        let Some(next) = one_child(body, "next-authentication")? else {
            return Ok(None);
        };
        let methods = one_child(next, "authentication-methods")?
            .ok_or(Error::Invalid("missing authentication methods"))?;
        let mut values = Vec::new();
        for method in methods.children().filter(|n| n.has_tag_name("method")) {
            let text = method.text().unwrap_or("");
            if text.is_empty() || method.children().any(|n| n.is_element()) {
                return Err(Error::Invalid("invalid authentication method"));
            }
            if text.len() > 128 || values.len() >= 32 {
                return Err(Error::Limit);
            }
            if values.iter().any(|v| v == text) {
                return Err(Error::Invalid("duplicate authentication method"));
            }
            values.push(text.to_owned());
        }
        if values.is_empty() {
            return Err(Error::Invalid("empty authentication methods"));
        }
        Ok(Some(values))
    }
    /// Native next-authentication parser0x1038b8 copies the disclaimer child text.
    pub fn authentication_disclaimer(
        &self,
        response_tag: &str,
    ) -> Result<Option<Zeroizing<String>>> {
        let Some(methods) = self.authentication_methods(response_tag)? else {
            return Ok(None);
        };
        if !methods.iter().any(|m| m == "AUTHENTICATE_VIA_DISCLAIMER") {
            return Ok(None);
        }
        let doc = self.document();
        let body = one_child(doc.root_element(), response_tag)?.unwrap();
        let next = one_child(body, "next-authentication")?.unwrap();
        let notice =
            one_child(next, "disclaimer")?.ok_or(Error::Invalid("missing broker disclaimer"))?;
        if notice.children().any(|n| n.is_element()) {
            return Err(Error::Invalid("invalid broker disclaimer"));
        }
        let text = notice.text().unwrap_or("");
        if text.is_empty() {
            return Err(Error::Invalid("empty broker disclaimer"));
        }
        if text.len() > 64 * 1024 {
            return Err(Error::Limit);
        }
        Ok(Some(Zeroizing::new(text.to_owned())))
    }
    pub fn parse(xml: String) -> Result<Self> {
        if xml.len() > 4 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let xml = Zeroizing::new(xml);
        let doc = roxmltree::Document::parse(&xml)?;
        if doc.root_element().tag_name().name() != "pcoip-client" {
            return Err(Error::Invalid("unexpected broker response envelope"));
        }
        Ok(Self { xml })
    }
    pub fn document(&self) -> roxmltree::Document<'_> {
        roxmltree::Document::parse(&self.xml).expect("validated immutable XML")
    }
    pub fn version(&self) -> Result<Version> {
        let doc = self.document();
        match doc.root_element().attribute("version") {
            Some("2.1") | Some("2.1.0") => Ok(Version::V21),
            Some("2.2") | Some("2.2.0") => Ok(Version::V22),
            _ => Err(Error::Invalid("unsupported broker version")),
        }
    }
    /// Tag names only; no values, authentication tokens, or keys enter this summary.
    pub fn field_names(&self) -> Vec<String> {
        self.document()
            .descendants()
            .filter(|n| n.is_element())
            .map(|n| n.tag_name().name().to_owned())
            .collect()
    }
}

/// Selected fields in a hello response. Certificate strings are deliberately not Debug.
pub struct HelloDetails {
    pub version: Version,
    pub authentication_methods: Vec<String>,
    pub domains: Vec<String>,
    pub session_certificates: Vec<String>,
}
impl Response {
    /// Evidence: BrokerClient 0xe6a28, 0x1038b8, 0x10a7d4.
    pub fn hello_details(&self) -> Result<HelloDetails> {
        let version = self.version()?;
        let doc = self.document();
        let root = doc.root_element();
        let _ = root;
        let body = response_body(&doc, "hello-resp", "missing hello response")?;
        let next = one_child(body, "next-authentication")?
            .ok_or(Error::Invalid("missing next authentication"))?;
        let methods = one_child(next, "authentication-methods")?
            .ok_or(Error::Invalid("missing authentication methods"))?;
        let authentication_methods = methods
            .children()
            .filter(|n| n.has_tag_name("method"))
            .map(|n| n.text().unwrap_or("").to_owned())
            .collect::<Vec<_>>();
        if authentication_methods.is_empty() || authentication_methods.iter().any(|n| n.is_empty())
        {
            return Err(Error::Invalid("empty authentication methods"));
        }
        let domains = one_child(next, "domains")?
            .map(|parent| {
                parent
                    .children()
                    .filter(|n| n.has_tag_name("domain"))
                    .map(|n| n.text().unwrap_or("").to_owned())
                    .collect()
            })
            .unwrap_or_default();
        let mut session_certificates = Vec::new();
        if let Some(session) = one_child(body, "session-certificate")? {
            let list = one_child(session, "certificate-list")?
                .ok_or(Error::Invalid("missing session certificate list"))?;
            for certificate in list.children().filter(|n| n.has_tag_name("certificate")) {
                let text = certificate
                    .text()
                    .filter(|t| !t.is_empty())
                    .ok_or(Error::Invalid("empty session certificate"))?;
                session_certificates.push(text.to_owned());
            }
            if session_certificates.is_empty() {
                return Err(Error::Invalid("empty session certificate list"));
            }
        }
        Ok(HelloDetails {
            version,
            authentication_methods,
            domains,
            session_certificates,
        })
    }
    /// Parse only a dialog explicitly offered in this response. Limits are local
    /// UI/input bounds, not guesses about how a password and OTP are combined.
    pub fn authentication_dialog(&self, response_tag: &str) -> Result<Option<DialogChallenge>> {
        let doc = self.document();
        let body = one_child(doc.root_element(), response_tag)?
            .ok_or(Error::Invalid("missing requested broker response"))?;
        let Some(next) = one_child(body, "next-authentication")? else {
            return Ok(None);
        };
        let methods = one_child(next, "authentication-methods")?
            .ok_or(Error::Invalid("missing authentication methods"))?;
        if !methods
            .children()
            .any(|n| n.has_tag_name("method") && n.text() == Some("AUTHENTICATE_VIA_DIALOG"))
        {
            return Ok(None);
        }
        let dialog = one_child(next, "dialog-parameters")?
            .ok_or(Error::Invalid("missing broker authentication dialog"))?;
        let text = |node, tag, required| -> Result<String> {
            let value = one_child(node, tag)?;
            if required && value.is_none() {
                return Err(Error::Invalid("missing authentication dialog field"));
            }
            let value = value.and_then(|n| n.text()).unwrap_or("");
            if value.len() > 4096 {
                return Err(Error::Limit);
            }
            Ok(value.to_owned())
        };
        let boolean = |node: roxmltree::Node<'_, '_>, name| -> Result<bool> {
            match node.attribute(name) {
                None | Some("false") => Ok(false),
                Some("true") => Ok(true),
                _ => Err(Error::Invalid("invalid authentication dialog flag")),
            }
        };
        let prompt = text(dialog, "prompt", true)?;
        let error_text = text(dialog, "error-text", false)?;
        let mut fields: Vec<DialogField> = Vec::new();
        if let Some(parent) = one_child(dialog, "fields")? {
            for node in parent.children().filter(|n| n.has_tag_name("field")) {
                if fields.len() >= 16 {
                    return Err(Error::Limit);
                }
                let read_only = match node.attribute("type") {
                    Some("text") => false,
                    Some("read-only-text") => true,
                    _ => {
                        return Err(Error::Invalid(
                            "unsupported authentication dialog field type",
                        ));
                    }
                };
                let id = text(node, "id", true)?;
                if id.is_empty() || fields.iter().any(|f| f.id == id) {
                    return Err(Error::Invalid("invalid authentication dialog field ID"));
                }
                let label = text(node, "label", true)?;
                let value = Zeroizing::new(text(node, "text", true)?);
                let value_node = one_child(node, "text")?.unwrap();
                fields.push(DialogField {
                    id,
                    label,
                    value,
                    read_only,
                    hidden: boolean(value_node, "hidden")?,
                    do_not_log: boolean(value_node, "do-not-log")?,
                });
            }
        }
        let mut buttons: Vec<DialogButton> = Vec::new();
        if let Some(parent) = one_child(dialog, "buttons")? {
            for node in parent.children().filter(|n| n.has_tag_name("button")) {
                if buttons.len() >= 8 {
                    return Err(Error::Limit);
                }
                let id = text(node, "id", true)?;
                if id.is_empty() || buttons.iter().any(|b| b.id == id) {
                    return Err(Error::Invalid("invalid authentication dialog button ID"));
                }
                buttons.push(DialogButton {
                    id,
                    label: text(node, "label", true)?,
                    is_default: boolean(node, "is-default")?,
                });
            }
        }
        if buttons.is_empty() {
            return Err(Error::Invalid("authentication dialog has no buttons"));
        }
        Ok(Some(DialogChallenge {
            prompt,
            error_text,
            fields,
            buttons,
        }))
    }
    pub fn result_id(&self, response_tag: &str) -> Result<String> {
        let doc = self.document();
        let body = response_body(&doc, response_tag, "missing requested broker response")?;
        Ok(result_code(body)?.to_owned())
    }
}
fn one_child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Result<Option<roxmltree::Node<'a, 'input>>> {
    // Native parsers use rapidxml first_node(name): the first match wins.
    Ok(node.children().find(|n| n.has_tag_name(name)))
}
/// Native BrokerResponseResult::parse 0x121c10: <result><result-id/>
/// <result-str/></result>. The flat form is kept for older synthetic peers.
fn result_code<'a>(body: roxmltree::Node<'a, '_>) -> Result<&'a str> {
    let holder = one_child(body, "result")?.unwrap_or(body);
    one_child(holder, "result-id")?
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or(Error::Invalid("missing broker result ID"))
}
/// Broker result codes are identifiers; anything else is not echoed.
pub(crate) fn broker_code(code: &str) -> Error {
    if !code.is_empty()
        && code.len() <= 80
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Error::Broker(code.to_owned())
    } else {
        Error::Invalid("the broker returned an unrecognized result")
    }
}
/// The expected response element, or the broker's <error-resp> result
/// (native PCoIPBrokerResponseParser::parseResponse 0xe653c dispatch).
fn response_body<'a, 'input>(
    doc: &'a roxmltree::Document<'input>,
    tag: &str,
    missing: &'static str,
) -> Result<roxmltree::Node<'a, 'input>> {
    let root = doc.root_element();
    if let Some(body) = one_child(root, tag)? {
        return Ok(body);
    }
    if let Some(error) = one_child(root, "error-resp")? {
        return Err(broker_code(result_code(error)?));
    }
    Err(Error::Invalid(missing))
}

#[derive(Clone)]
pub struct Resource {
    pub name: String,
    pub id: String,
    pub resource_type: String,
    pub protocols: Vec<String>,
    pub state: Option<String>,
}
impl Response {
    /// Native evidence: Broker 0xe5a64, 0x715a4. Replace encrypted XML nodes
    /// with authenticated plaintext siblings, preserving their position.
    pub fn decrypt_authentication_blobs(&self, key: &[u8; 32]) -> Result<Self> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let document = self.document();
        let nodes: Vec<_> = document
            .descendants()
            .filter(|n| n.has_tag_name("authentication-blob"))
            .collect();
        if nodes.len() > 64 {
            return Err(Error::Limit);
        }
        let mut result = Zeroizing::new(String::new());
        let mut cursor = 0;
        for node in nodes {
            let range = node.range();
            if range.start < cursor || node.children().any(|n| n.is_element()) {
                return Err(Error::Invalid("nested authentication blob"));
            }
            let encoded = Zeroizing::new(
                node.children()
                    .filter(|n| n.is_text())
                    .filter_map(|n| n.text())
                    .flat_map(str::bytes)
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect::<Vec<_>>(),
            );
            let packed = STANDARD
                .decode(&*encoded)
                .map_err(|_| Error::Invalid("invalid authentication blob base64"))?;
            let plaintext = crypto::open(key, &packed)?;
            let text = std::str::from_utf8(&plaintext)
                .map_err(|_| Error::Invalid("invalid decrypted XML encoding"))?;
            let fragment = Zeroizing::new(format!("<fragment>{text}</fragment>"));
            let parsed = roxmltree::Document::parse(&fragment)?;
            if parsed
                .descendants()
                .any(|n| n.has_tag_name("authentication-blob"))
            {
                return Err(Error::Invalid("recursive authentication blob"));
            }
            let added = range.start - cursor + text.len();
            if result
                .len()
                .checked_add(added)
                .is_none_or(|n| n > 4 * 1024 * 1024)
            {
                return Err(Error::Limit);
            }
            result.push_str(&self.xml[cursor..range.start]);
            result.push_str(text);
            cursor = range.end;
        }
        if result.len() + self.xml.len() - cursor > 4 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        result.push_str(&self.xml[cursor..]);
        Self::parse(std::mem::take(&mut *result))
    }
    /// Native evidence: Broker 0x118a94 and Resource::parse at 0x1191b8.
    pub fn resources(&self) -> Result<Vec<Resource>> {
        if self.result_id("get-resource-list-resp")? != "LIST_SUCCESSFUL" {
            return Err(broker_code(&self.result_id("get-resource-list-resp")?));
        }
        let doc = self.document();
        let body = response_body(
            &doc,
            "get-resource-list-resp",
            "missing resource list response",
        )?;
        let mut resources = Vec::new();
        for node in body.children().filter(|n| n.has_tag_name("resource")) {
            if resources.len() >= 1024 {
                return Err(Error::Limit);
            }
            // Native Resource::parse 0x1191b8 requires these elements but
            // accepts empty values.
            let text = |tag| -> Result<String> {
                Ok(one_child(node, tag)?
                    .ok_or(Error::Invalid("missing resource field"))?
                    .text()
                    .unwrap_or("")
                    .to_owned())
            };
            let protocols = one_child(node, "protocols")?
                .map(|n| {
                    n.children()
                        .filter(|n| n.has_tag_name("protocol"))
                        .filter_map(|n| n.text())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            resources.push(Resource {
                name: text("resource-name")?,
                id: text("resource-id")?,
                resource_type: text("resource-type")?,
                protocols,
                state: one_child(node, "resource-state")?
                    .and_then(|n| n.text())
                    .map(str::to_owned),
            });
        }
        Ok(resources)
    }
}

/// Allocation handoff credentials are deliberately excluded from Debug output.
pub struct DesktopTarget {
    pub ip_address: String,
    pub hostname: String,
    pub sni: String,
    pub port: u16,
    pub session_id: Zeroizing<String>,
    pub connect_tag: Zeroizing<String>,
    pub certificate: Option<Zeroizing<String>>,
    /// Preserve unclassified target fields for subsequent protocol recovery.
    pub xml: Zeroizing<String>,
    pub use_broker_address: bool,
}
impl DesktopTarget {
    /// `use-broker-address-as-target` (presence-only child, native Target
    /// 0x111d24): connect to the broker's address with this target's port,
    /// SNI, session ID and tag.
    pub fn route_via_broker(&mut self, broker_ip: &str) {
        if self.use_broker_address {
            self.ip_address = broker_ip.to_owned();
        }
    }
}
pub enum AllocationOutcome {
    Ready(DesktopTarget),
    PendingAuthentication(AllocationAuthentication),
    PendingRetry,
    Failed(String),
}
/// No Debug: allocation responses may carry session encryption material.
pub struct AllocationAuthentication {
    pub domains: Vec<String>,
    pub encrypt: bool,
    pub certificate: Option<String>,
}
impl Response {
    /// Evidence: BrokerClient allocation parsers 0x10c71c (2.1) and 0x10e49c
    /// (2.2), both reading the result via BrokerResponseResult::parseOrThrow
    /// (nested <result>), and Target parser 0x111d24.
    pub fn allocation(&self) -> Result<AllocationOutcome> {
        let doc = self.document();
        let body = response_body(
            &doc,
            "allocate-resource-resp",
            "missing allocation response",
        )?;
        let result = result_code(body)?;
        match result {
            "ALLOC_PENDING_AUTHENTICATION" => {
                let challenge = one_child(body, "authenticate-session")?
                    .ok_or(Error::Invalid("missing desktop authentication challenge"))?;
                if challenge.attribute("method") != Some("password") {
                    return Err(Error::Invalid("unsupported desktop authentication method"));
                }
                let encrypt = match challenge.attribute("encrypt") {
                    None | Some("true") => true,
                    Some("false") => false,
                    _ => return Err(Error::Invalid("invalid desktop encryption flag")),
                };
                let mut domains = Vec::new();
                if let Some(parent) = one_child(challenge, "domains")? {
                    for node in parent.children().filter(|n| n.has_tag_name("domain")) {
                        if node.children().any(|n| n.is_element()) {
                            return Err(Error::Invalid("nested desktop domain"));
                        }
                        let domain = node.text().unwrap_or("");
                        if domains.len() >= 64 || domain.len() > 256 {
                            return Err(Error::Limit);
                        }
                        domains.push(domain.to_owned());
                    }
                }
                let certificate = if let Some(session) = one_child(body, "session-certificate")? {
                    let list = one_child(session, "certificate-list")?
                        .ok_or(Error::Invalid("missing desktop session certificate list"))?;
                    let certificates: Vec<_> = list
                        .children()
                        .filter(|n| n.has_tag_name("certificate"))
                        .collect();
                    let first = certificates
                        .first()
                        .ok_or(Error::Invalid("empty desktop session certificate list"))?;
                    if first.children().any(|n| n.is_element()) {
                        return Err(Error::Invalid("nested desktop session certificate"));
                    }
                    let pem = first
                        .text()
                        .filter(|p| !p.is_empty())
                        .ok_or(Error::Invalid("empty desktop session certificate"))?;
                    if pem.len() > 65536 || certificates.len() > 16 {
                        return Err(Error::Limit);
                    }
                    Some(pem.to_owned())
                } else {
                    None
                };
                Ok(AllocationOutcome::PendingAuthentication(
                    AllocationAuthentication {
                        domains,
                        encrypt,
                        certificate,
                    },
                ))
            }
            "ALLOC_PENDING_TRY_AGAIN" => Ok(AllocationOutcome::PendingRetry),
            "ALLOC_SUCCESSFUL" => {
                if one_child(body, "provision-info")?.is_some() {
                    return Err(Error::Invalid("session provisioning is not implemented"));
                }
                // Gateway and alternate routing need their own handshake. Never silently
                // connect directly when the broker has supplied a routed session.
                for field in [
                    "gateways",
                    "alternate-targets",
                    "alternate-target",
                    "gateway-ticket-info",
                ] {
                    if let Some(route) = one_child(body, field)?
                        && (route.attributes().len() != 0
                            || route.children().any(|node| {
                                node.is_element()
                                    || (node.is_text()
                                        && node.text().is_some_and(|text| !text.trim().is_empty()))
                            }))
                    {
                        return Err(Error::Invalid("routed allocation is not implemented"));
                    }
                }
                if let Some(protocol) = one_child(body, "protocol")?
                    && protocol.text() != Some("PCOIP")
                {
                    return Err(Error::Invalid("unexpected allocation protocol"));
                }
                let target = one_child(body, "target")?
                    .ok_or(Error::Invalid("missing allocation target"))?;
                let port = required_text(target, "port")?
                    .parse::<u16>()
                    .map_err(|_| Error::Invalid("invalid allocation port"))?;
                if port == 0 {
                    return Err(Error::Invalid("zero allocation port"));
                }
                let connect_tag = required_text(target, "connect-tag")?;
                if connect_tag.is_empty() {
                    return Err(Error::Invalid("empty connect tag"));
                }
                Ok(AllocationOutcome::Ready(DesktopTarget {
                    ip_address: required_text(target, "ip-address")?.to_owned(),
                    hostname: required_text(target, "hostname")?.to_owned(),
                    sni: required_text(target, "sni")?.to_owned(),
                    port,
                    session_id: Zeroizing::new(required_text(target, "session-id")?.to_owned()),
                    connect_tag: Zeroizing::new(connect_tag.to_owned()),
                    certificate: one_child(target, "certificate")?
                        .map(|n| Zeroizing::new(n.text().unwrap_or("").to_owned())),
                    xml: Zeroizing::new(self.xml[target.range()].to_owned()),
                    // Native Target::parseOptional0x111d24 reads a child flag,
                    // not an attribute. Treat the old attribute spelling as
                    // routed too so it cannot silently trigger a direct attempt.
                    use_broker_address: one_child(target, "use-broker-address-as-target")?
                        .is_some()
                        || target.attribute("use-broker-address-as-target").is_some(),
                }))
            }
            value if value.starts_with("ALLOC_FAILED_") => {
                Ok(AllocationOutcome::Failed(value.to_owned()))
            }
            other => Err(broker_code(other)),
        }
    }
}
fn required_text<'a, 'input>(node: roxmltree::Node<'a, 'input>, name: &str) -> Result<&'a str> {
    // Named, so a broker reply that lacks one shows which (2026-10-16: seen
    // twice on a second allocation in one helper, field unknown).
    let missing = match name {
        "port" => "missing allocation field: port",
        "connect-tag" => "missing allocation field: connect-tag",
        "ip-address" => "missing allocation field: ip-address",
        "hostname" => "missing allocation field: hostname",
        "sni" => "missing allocation field: sni",
        "session-id" => "missing allocation field: session-id",
        _ => "missing allocation field",
    };
    let child = one_child(node, name)?.ok_or(Error::Invalid(missing))?;
    if child.children().any(|n| n.is_element()) {
        return Err(Error::Invalid("nested allocation field"));
    }
    Ok(child.text().unwrap_or(""))
}
