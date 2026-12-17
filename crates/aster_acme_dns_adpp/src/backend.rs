//! ADPP participates in the same catalog as native provider implementations.
use aster_acme_dns::{
    ProviderError,
    backend::{
        ADPP_BACKEND_ID, BackendDescriptor, BackendImplementation, BackendRegistration,
        BackendSettings, Configured, DnsBackend, configuration_error,
    },
};
use std::{sync::Arc, time::Duration};

#[linkme::distributed_slice(aster_acme_dns::backend::BACKENDS)]
static REGISTRATION: BackendRegistration = BackendRegistration {
    create: || Arc::new(AdppBackend),
};

struct AdppBackend;
impl DnsBackend for AdppBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: ADPP_BACKEND_ID,
            label: "External ADPP executable",
            config_version: 1,
            mutation_model: aster_acme_dns::backend::MutationModel::ExternalProtocol,
            fields: &[],
        }
    }
    fn configure(&self, config: &BackendSettings) -> Result<Configured, ProviderError> {
        let BackendSettings::External { executable, args } = config else {
            return Err(configuration_error(
                "ADPP requires an absolute executable and valid arguments",
            ));
        };
        if !executable.is_absolute() || args.iter().any(|arg| arg.contains('\0')) {
            return Err(configuration_error(
                "ADPP requires an absolute executable and valid arguments",
            ));
        }
        Ok(Configured {
            binding: serde_json::to_string(&(executable.as_os_str(), args))
                .map_err(|_| configuration_error("invalid ADPP executable identity"))?,
            implementation: BackendImplementation::External(Arc::new(crate::AdppProvider::new(
                crate::Executable {
                    program: executable.clone(),
                    args: args.iter().map(Into::into).collect(),
                    timeout: Duration::from_secs(300),
                },
            ))),
        })
    }
}
