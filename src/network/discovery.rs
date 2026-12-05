use std::time::Duration;

use iroh::{Endpoint, address_lookup::AddrFilter};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tracing::{info, warn};

#[derive(Clone, Copy)]
pub(super) enum DiscoveryMode {
    Join,
    Run,
}

pub(super) fn attach_local_discovery(
    endpoint: &Endpoint,
    enabled: bool,
    mode: DiscoveryMode,
) -> bool {
    if !enabled {
        info!("local discovery disabled");
        return false;
    }
    let services = match endpoint.address_lookup() {
        Ok(services) => services,
        Err(error) => {
            warn!(error = %error, "unable to attach local discovery; continuing without it");
            return false;
        }
    };
    let mut builder = MdnsAddressLookup::builder().service_name("syncbox");
    if matches!(mode, DiscoveryMode::Join) {
        builder = builder.discovery_cadence(Duration::from_millis(100));
    }
    match builder
        .addr_filter(AddrFilter::ip_only())
        .build(endpoint.id())
    {
        Ok(service) => {
            services.add(service);
            info!("local discovery enabled");
            true
        }
        Err(error) => {
            warn!(error = %error, "unable to start local discovery; continuing without it");
            false
        }
    }
}
