//! Build the actual TLS endpoints once. Approvals bind to their loaded public
//! identities and modes, independent of paths, PEM whitespace and secrets.
use crate::{config::Config, eap::Engine, https, radsec, tls::Profile};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;

type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Services {
    pub eap: Option<Engine>,
    pub radsec: Option<Arc<radsec::Transport>>,
    pub enrollment: Option<Arc<https::Transport>>,
    pub management: Option<Arc<https::Transport>>,
    pub console: Option<Arc<https::Transport>>,
}

// Keep this projection limited to public, reviewable TLS identity data.
#[derive(Serialize)]
pub(crate) struct Policy<'a> {
    format: u8,
    eap_tls: Option<&'a Profile>,
    radsec: Option<&'a Profile>,
    enrollment: Option<&'a Profile>,
    management: Option<&'a Profile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    console: Option<ConsolePolicy<'a>>,
    issuing_ca_sha256: Option<&'a str>,
    nas_pins_sha256: Option<String>,
}

#[derive(Serialize)]
struct ConsolePolicy<'a> {
    tls: &'a Profile,
    origins: &'a [String],
    rp_id: Option<&'a str>,
}

impl Policy<'_> {
    pub fn digest(&self) -> Result<[u8; 32]> {
        // Match an independent review of the CLI output even if downstream
        // crates enable serde_json's preserve_order feature.
        let mut policy =
            serde_json::to_value(self).map_err(|_| "TLS policy serialization failed")?;
        policy.sort_all_objects();
        let bytes = serde_json::to_vec(&policy).map_err(|_| "TLS policy serialization failed")?;
        Ok(Sha256::digest(bytes).into())
    }
}

impl Services {
    pub fn load(config: &Config) -> Result<Self> {
        let eap = config.eap_tls.as_ref().map(Engine::new).transpose()?;
        let radsec = config
            .radsec
            .as_ref()
            .map(|opts| radsec::Transport::new(opts, config.radsec_pins.clone()).map(Arc::new))
            .transpose()?;
        let enrollment = config
            .enrollment
            .as_ref()
            .map(|_| https::Transport::enrollment(config))
            .transpose()?;
        let management = config
            .management
            .as_ref()
            .map(|_| {
                https::Transport::management(
                    config,
                    enrollment.as_ref().and_then(|service| service.issuer_id()),
                )
            })
            .transpose()?;
        let console = config
            .console
            .as_ref()
            .filter(|settings| settings.managed())
            .map(|_| {
                https::Transport::operator_console(
                    config,
                    enrollment.as_ref().and_then(|service| service.issuer_id()),
                )
            })
            .transpose()?;

        // Compare in-memory anchors. Reopening a path could check a different
        // trust bundle if the operator replaces files during startup.
        if let (Some(auth), Some(web)) = (&eap, &enrollment)
            && auth.server.profile.client_ca_sha256 != web.server.profile.client_ca_sha256
        {
            return Err("inconsistent EAP and enrollment trust");
        }
        if let Some(admin) = &management {
            if let Some(auth) = &eap {
                admin.server.require_distinct_ca(&auth.server)?;
            }
            if let Some(nas) = &radsec {
                admin.server.require_distinct_ca(&nas.server)?;
            }
        }
        Ok(Self {
            eap,
            radsec,
            enrollment,
            management,
            console,
        })
    }

    pub fn policy<'a>(&'a self, config: &'a Config) -> Policy<'a> {
        let nas_pins_sha256 = self.radsec.as_ref().map(|_| {
            let mut pins = config.radsec_pins.iter().collect::<Vec<_>>();
            pins.sort_unstable();
            let mut hash = Sha256::new();
            for (pin, nas) in pins {
                hash.update(pin);
                // NAS aliases are limited to 64 ASCII bytes by Config.
                hash.update([nas.len() as u8]);
                hash.update(nas.as_bytes());
            }
            format!("{:x}", hash.finalize())
        });
        Policy {
            format: 1,
            eap_tls: self.eap.as_ref().map(|s| s.server.profile.as_ref()),
            radsec: self.radsec.as_ref().map(|s| s.server.profile.as_ref()),
            enrollment: self.enrollment.as_ref().map(|s| s.server.profile.as_ref()),
            management: self.management.as_ref().map(|s| s.server.profile.as_ref()),
            console: self.console.as_ref().zip(config.console.as_ref()).map(
                |(service, settings)| ConsolePolicy {
                    tls: service.server.profile.as_ref(),
                    origins: &settings.origins,
                    rp_id: settings.rp_id.as_deref(),
                },
            ),
            issuing_ca_sha256: self.enrollment.as_ref().and_then(|s| s.issuer_id()),
            nas_pins_sha256,
        }
    }
}
