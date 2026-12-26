//! HP broker authentication, resource discovery, and allocation state machine.
use crate::{
    Error, Result,
    broker::{self, ClientInfo, HelloDetails, Resource, Response, Version},
    certificates,
    crypto::Envelope,
    transport::BrokerTransport,
};
use rand::rngs::OsRng;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub struct BrokerSession {
    transport: Option<BrokerTransport>,
    hello: HelloDetails,
    encryption: Option<Envelope>,
    authenticated: bool,
    dialog: Option<broker::DialogChallenge>,
    disclaimer: Option<Zeroizing<String>>,
    allocation_metadata: crate::transport::AllocationMetadata,
    allocation_certificate: Option<String>,
}
impl BrokerSession {
    pub fn connect(server: &str, ca_pem: Option<&[u8]>, info: &ClientInfo) -> Result<Self> {
        let transport = BrokerTransport::new(server, ca_pem)?;
        #[cfg(target_os = "macos")]
        let native_info = transport.native_client_info(info)?;
        #[cfg(target_os = "macos")]
        let info = &native_info;
        let allocation_metadata = transport.allocation_metadata()?;
        let request = broker::envelope(
            Version::V22,
            &broker::hello(info, Version::V22, broker::Capabilities::default()),
        );
        let response = transport.post(&request)?;
        let hello = response.hello_details()?;
        let dialog = response.authentication_dialog("hello-resp")?;
        let disclaimer = response.authentication_disclaimer("hello-resp")?;
        let authenticated = hello
            .authentication_methods
            .iter()
            .any(|m| m == "AUTHENTICATION_NOT_REQUIRED")
            && disclaimer.is_none()
            && dialog.is_none();
        Ok(Self {
            transport: Some(transport),
            hello,
            encryption: None,
            authenticated,
            dialog,
            disclaimer,
            allocation_metadata,
            allocation_certificate: None,
        })
    }
    pub fn allocation_metadata(&self) -> Result<crate::transport::AllocationMetadata> {
        self.transport()?;
        Ok(self.allocation_metadata.clone())
    }
    fn transport(&self) -> Result<&BrokerTransport> {
        self.transport
            .as_ref()
            .ok_or(Error::Invalid("broker session is closed"))
    }
    /// End pending or authenticated login on the existing connection only.
    /// Always release the socket/cookies and wipe authentication state, including
    /// when the peer fails to acknowledge bye. Repeated close is a local no-op.
    pub fn close(&mut self) -> Result<()> {
        self.authenticated = false;
        self.dialog = None;
        self.disclaimer = None;
        self.encryption = None;
        self.allocation_certificate = None;
        let Some(transport) = self.transport.take() else {
            return Ok(());
        };
        transport
            .post_if_connected(
                &broker::envelope(self.hello.version, broker::bye()),
                Duration::from_secs(2),
            )
            .map(|_| ())
    }
    pub fn hello(&self) -> &HelloDetails {
        &self.hello
    }
    pub fn pending_dialog(&self) -> Option<&broker::DialogChallenge> {
        self.dialog.as_ref()
    }
    pub fn pending_disclaimer(&self) -> Option<&str> {
        self.disclaimer.as_deref().map(|v| v.as_str())
    }
    /// A broker session key exists (2.2 encrypted authentication). The
    /// official client creates desktop mutual authentication only then.
    pub fn has_session_key(&self) -> bool {
        self.encryption.is_some()
    }
    pub fn authentication_complete(&self) -> bool {
        self.authenticated
    }
    pub fn authenticate_disclaimer(&mut self, accepted: bool) -> Result<bool> {
        // Native PCoIPBrokerDisclaimerAuthenticationRequest 0xfc17c is the same
        // for every protocol version.
        if self.authenticated || self.disclaimer.is_none() {
            return Err(Error::Invalid("broker has not requested a disclaimer"));
        }
        let mut response = self.transport()?.post(&broker::envelope(
            self.hello.version,
            &broker::disclaimer(accepted),
        ))?;
        if let Some(envelope) = &self.encryption {
            response = response.decrypt_authentication_blobs(envelope.key())?;
        }
        // A declined notice can never authorize discovery, even if the peer
        // incorrectly responds with a successful authentication result.
        if !accepted {
            let _ = self.close();
            return Err(Error::Invalid("server notice declined"));
        }
        self.accept_authentication(response)
    }
    pub fn authenticate_password(
        &mut self,
        username: &str,
        domain: &str,
        password: &str,
    ) -> Result<()> {
        if self.begin_password(username, domain, password)? {
            Ok(())
        } else {
            Err(Error::Invalid(
                "additional broker authentication is required; use the native login application",
            ))
        }
    }
    /// Returns true only when all broker authentication steps have completed.
    pub fn begin_password(&mut self, username: &str, domain: &str, password: &str) -> Result<bool> {
        if self.authenticated
            || self.disclaimer.is_some()
            || self.dialog.is_some()
        {
            return Err(Error::Invalid("broker session already authenticated"));
        }
        if !self
            .hello
            .authentication_methods
            .iter()
            .any(|m| m == "AUTHENTICATE_VIA_PASSWORD")
        {
            return Err(Error::Invalid(
                "broker has not offered supported password authentication",
            ));
        }
        // Native send_password_authentication 0xbc79c: negotiated versions
        // below 2.1.1 use the V21 request (no session encryption).
        if self.hello.version == Version::V21 {
            let xml = broker::envelope(
                self.hello.version,
                &broker::password_v21(username, domain, password),
            );
            let response = self.transport()?.post(&xml)?;
            return self.accept_authentication(response);
        }
        let certificate = self
            .hello
            .session_certificates
            .first()
            .ok_or(Error::Invalid(
                "broker has no session encryption certificate",
            ))?;
        let public_key = certificates::encryption_key(certificate)?;
        let plaintext = broker::password_blob(password);
        let envelope = match &self.encryption {
            Some(previous) => crate::crypto::seal_with_key(
                &mut OsRng,
                &public_key,
                previous.key(),
                plaintext.as_bytes(),
            )?,
            None => crate::crypto::seal(&mut OsRng, &public_key, plaintext.as_bytes())?,
        };
        let xml = broker::envelope(
            self.hello.version,
            &broker::password_v22(username, domain, &envelope),
        );
        let response = self
            .transport()?
            .post(&xml)?
            .decrypt_authentication_blobs(envelope.key())?;
        // Keep the negotiated AES key for subsequent encrypted responses and PSDP.
        self.encryption = Some(envelope);
        self.accept_authentication(response)
    }
    /// IDs and read-only values remain bound to the most recent server challenge.
    /// Empty editable values are allowed: the selected button may be Cancel/Back.
    pub fn authenticate_dialog(
        &mut self,
        button_id: &str,
        answers: Vec<broker::DialogAnswer>,
    ) -> Result<bool> {
        if self.authenticated || self.disclaimer.is_some() {
            return Err(Error::Invalid(
                "broker dialog authentication is unavailable",
            ));
        }
        let challenge = self
            .dialog
            .as_ref()
            .ok_or(Error::Invalid("broker has not requested a login dialog"))?;
        if !challenge
            .buttons
            .iter()
            .any(|button| button.id == button_id)
            || answers.len() != challenge.fields.iter().filter(|f| !f.read_only).count()
        {
            return Err(Error::Invalid("invalid authentication dialog response"));
        }
        for (index, answer) in answers.iter().enumerate() {
            if answer.text.len() > 8192
                || answers[..index].iter().any(|a| a.id == answer.id)
                || !challenge
                    .fields
                    .iter()
                    .any(|f| !f.read_only && f.id == answer.id)
            {
                return Err(Error::Invalid("invalid authentication dialog response"));
            }
        }
        let fields: Vec<_> = challenge
            .fields
            .iter()
            .map(|field| broker::DialogAnswer {
                id: field.id.clone(),
                text: Zeroizing::new(if field.read_only {
                    field.value.to_string()
                } else {
                    answers
                        .iter()
                        .find(|a| a.id == field.id)
                        .unwrap()
                        .text
                        .to_string()
                }),
            })
            .collect();
        if self.hello.version == Version::V21 {
            let xml = broker::envelope(self.hello.version, &broker::dialog_v21(&fields, button_id));
            let response = self.transport()?.post(&xml)?;
            return self.accept_authentication(response);
        }
        let plaintext = broker::dialog_blob(&fields, button_id);
        let certificate = self
            .hello
            .session_certificates
            .first()
            .ok_or(Error::Invalid(
                "broker has no session encryption certificate",
            ))?;
        let public_key = certificates::encryption_key(certificate)?;
        let envelope = match &self.encryption {
            Some(previous) => crate::crypto::seal_with_key(
                &mut OsRng,
                &public_key,
                previous.key(),
                plaintext.as_bytes(),
            )?,
            None => crate::crypto::seal(&mut OsRng, &public_key, plaintext.as_bytes())?,
        };
        let xml = broker::envelope(self.hello.version, &broker::dialog_v22(&envelope));
        let response = self
            .transport()?
            .post(&xml)?
            .decrypt_authentication_blobs(envelope.key())?;
        self.encryption = Some(envelope);
        self.accept_authentication(response)
    }
    fn accept_authentication(&mut self, response: Response) -> Result<bool> {
        // Never allow discovery/allocation until the server explicitly completes
        // authentication; a successful first factor is still incomplete.
        self.dialog = None;
        self.disclaimer = None;
        match response.result_id("authenticate-resp")?.as_str() {
            "AUTH_SUCCESSFUL_AND_COMPLETE" => {
                self.authenticated = true;
                Ok(true)
            }
            "AUTH_SUCCESSFUL_AND_INCOMPLETE" | "AUTH_FAILED_DIALOG_INVALID_USER_ENTRY" => {
                self.hello.authentication_methods = response
                    .authentication_methods("authenticate-resp")?
                    .ok_or(Error::Invalid("missing next authentication"))?;
                self.dialog = response.authentication_dialog("authenticate-resp")?;
                self.disclaimer = response.authentication_disclaimer("authenticate-resp")?;
                if self.dialog.is_none()
                    && self.disclaimer.is_none()
                    && !self
                        .hello
                        .authentication_methods
                        .iter()
                        .any(|m| m == "AUTHENTICATE_VIA_PASSWORD")
                {
                    return Err(Error::Invalid(
                        "the broker requested an unsupported authentication step",
                    ));
                }
                Ok(false)
            }
            other => Err(broker::broker_code(other)),
        }
    }
    fn post(&self, body: &str) -> Result<Response> {
        self.post_with_timeout(body, Duration::from_secs(30))
    }
    fn post_with_timeout(&self, body: &str, timeout: Duration) -> Result<Response> {
        if !self.authenticated {
            return Err(Error::Invalid("broker session is not authenticated"));
        }
        let response = self
            .transport()?
            .post_with_timeout(&broker::envelope(self.hello.version, body), timeout)?;
        if let Some(envelope) = &self.encryption {
            response.decrypt_authentication_blobs(envelope.key())
        } else {
            Ok(response)
        }
    }
    pub fn allocate(&self, request: &broker::Allocation<'_>) -> Result<broker::AllocationOutcome> {
        self.post(&broker::allocate(request))?.allocation()
    }
    pub fn allocate_password(
        &mut self,
        request: &broker::Allocation<'_>,
        challenge: &broker::AllocationAuthentication,
        username: &str,
        domain: &str,
        password: &str,
    ) -> Result<broker::AllocationOutcome> {
        if !self.authenticated {
            return Err(Error::Invalid(
                "desktop password authentication is unavailable",
            ));
        }
        if username.trim().is_empty()
            || username.len() > 4096
            || domain.len() > 256
            || password.len() > 8192
        {
            return Err(Error::Invalid("invalid desktop credentials"));
        }
        if !challenge.domains.is_empty() && !challenge.domains.iter().any(|d| d == domain) {
            return Err(Error::Invalid("select a domain offered by the desktop"));
        }
        // V2.1 has no session encryption: native PasswordAuthenticationSession-
        // ResponseV21 0xf80dc sends html_encode'd plaintext fields.
        let envelope = if challenge.encrypt && self.hello.version == Version::V22 {
            let certificate = challenge
                .certificate
                .as_ref()
                .or(self.allocation_certificate.as_ref())
                .or(self.hello.session_certificates.first())
                .ok_or(Error::Invalid(
                    "desktop has no session encryption certificate",
                ))?;
            let public_key = certificates::encryption_key(certificate)?;
            let plaintext = broker::allocation_password_blob(password);
            Some(match &self.encryption {
                Some(previous) => crate::crypto::seal_with_key(
                    &mut OsRng,
                    &public_key,
                    previous.key(),
                    plaintext.as_bytes(),
                )?,
                None => crate::crypto::seal(&mut OsRng, &public_key, plaintext.as_bytes())?,
            })
        } else {
            None
        };
        let body =
            broker::allocate_password(request, username, domain, password, envelope.as_ref());
        if let Some(certificate) = &challenge.certificate {
            self.allocation_certificate = Some(certificate.clone());
        }
        // Commit the current DEK before parsing encrypted responses. Every request
        // has a fresh IV; an ambiguous transport failure is never replayed.
        if let Some(envelope) = envelope {
            self.encryption = Some(envelope);
        }
        self.post(&body)?.allocation()
    }
    /// Retry only the broker's explicit pending response, retaining cookies and
    /// encryption state. The two-second interval is a local connection policy.
    pub fn allocate_waiting(
        &self,
        request: &broker::Allocation<'_>,
        timeout: Duration,
        attempted: impl FnMut(u64),
    ) -> Result<broker::AllocationOutcome> {
        self.allocate_waiting_cancellable(request, timeout, attempted, || false)
    }
    pub fn allocate_waiting_cancellable(
        &self,
        request: &broker::Allocation<'_>,
        timeout: Duration,
        mut attempted: impl FnMut(u64),
        cancelled: impl Fn() -> bool,
    ) -> Result<broker::AllocationOutcome> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(Error::Invalid("invalid allocation timeout"));
        }
        let deadline = Instant::now() + timeout;
        let body = broker::allocate(request);
        let mut attempts = 0;
        loop {
            if cancelled() {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Error::Invalid("desktop allocation timed out"))?;
            attempts += 1;
            attempted(attempts);
            let result = self
                .post_with_timeout(&body, remaining.min(Duration::from_secs(30)))?
                .allocation()?;
            if !matches!(result, broker::AllocationOutcome::PendingRetry) {
                return Ok(result);
            }
            let retry_at = deadline.min(Instant::now() + Duration::from_secs(2));
            while Instant::now() < retry_at {
                if cancelled() {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
                }
                std::thread::sleep(
                    retry_at
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50)),
                );
            }
        }
    }
    pub fn resources(&self) -> Result<Vec<Resource>> {
        self.post(broker::resources())?.resources()
    }
}
impl Drop for BrokerSession {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = self.close();
        }
    }
}
