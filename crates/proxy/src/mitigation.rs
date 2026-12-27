use std::sync::Arc;

use usque_gateway_core::{
    FlowMetadata,
    config::{MitigationConfig, NetworkObjects, PayloadRule},
};

use crate::MitmProfileHandle;

pub struct Mitigator {
    handle: MitmProfileHandle,
    rules: Vec<PayloadRule>,
    objects: NetworkObjects,
}

impl Mitigator {
    pub fn new(
        config: &MitigationConfig,
        objects: &NetworkObjects,
        identity: Arc<usque_gateway_identity::IdentityStore>,
    ) -> Result<Option<Arc<Self>>, anyhow::Error> {
        if !config.enabled {
            return Ok(None);
        }
        let Some(profile) = config.legacy_profile() else {
            return Ok(None);
        };
        let handle = MitmProfileHandle::new(profile, config, objects, identity)?;
        Ok(Some(Arc::new(Self {
            handle,
            rules: config.rules.clone(),
            objects: objects.clone(),
        })))
    }

    pub fn profile_handle(&self) -> Option<MitmProfileHandle> {
        Some(self.handle.clone())
    }

    pub fn rules_for(&self, host: &str) -> Vec<PayloadRule> {
        self.rules
            .iter()
            .filter(|rule| {
                self.objects
                    .domain_groups
                    .iter()
                    .find(|group| group.name == rule.domain_group)
                    .is_some_and(|group| {
                        group
                            .domains
                            .iter()
                            .any(|pattern| crate::mitm::runtime::domain_matches(pattern, host))
                    })
            })
            .cloned()
            .collect()
    }

    pub fn should_intercept(&self, flow: &FlowMetadata) -> bool {
        self.handle.should_intercept(flow)
    }
}
