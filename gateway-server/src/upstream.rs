use crate::config::AppConfig;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;
use url::{Host, Url};

/// Build an HTTP client with the same SSRF protections used by the gateway.
pub fn build_secure_client(
    config: &AppConfig,
) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    config.validate_upstream_url()?;

    let upstream_url = Url::parse(&config.upstream.base_url)?;
    let host = upstream_url
        .host_str()
        .ok_or("Upstream hostname is missing")?;

    let mut client_builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.server.timeout_seconds))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    if matches!(upstream_url.host(), Some(Host::Domain(_))) {
        let addresses = resolve_and_validate_upstream(
            &upstream_url,
            config.security.block_cloud_metadata,
            config.security.allow_docker_host_gateway,
        )
        .map_err(std::io::Error::other)?;

        client_builder = client_builder.resolve_to_addrs(host, &addresses);
    }

    Ok(client_builder.build()?)
}

/// Resolve an upstream hostname and reject unsafe DNS results.
fn resolve_and_validate_upstream(
    url: &Url,
    block_cloud_metadata: bool,
    allow_docker_host_gateway: bool,
) -> Result<Vec<SocketAddr>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "Upstream hostname is missing".to_string())?;

    // Literal IP addresses are already checked by config validation.
    if let Some(ip) = match url.host() {
        Some(Host::Ipv4(ipv4)) => Some(IpAddr::V4(ipv4)),
        Some(Host::Ipv6(ipv6)) => Some(IpAddr::V6(ipv6)),
        _ => None,
    } {
        return Ok(vec![SocketAddr::new(
            ip,
            url.port_or_known_default()
                .ok_or_else(|| "Upstream port is missing".to_string())?,
        )]);
    }

    let port = url
        .port_or_known_default()
        .ok_or_else(|| "Upstream port is missing".to_string())?;

    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {}", host, e))?
        .collect();

    if addresses.is_empty() {
        return Err(format!("DNS returned no addresses for '{}'", host));
    }

    validate_resolved_addresses_with_docker_gateway(
        host,
        &addresses,
        block_cloud_metadata,
        allow_docker_host_gateway,
    )?;

    Ok(addresses)
}

fn validate_resolved_addresses_with_docker_gateway(
    host: &str,
    addresses: &[SocketAddr],
    block_cloud_metadata: bool,
    allow_docker_host_gateway: bool,
) -> Result<(), String> {
    for address in addresses {
        let ip = address.ip();

        let is_docker_gateway_ip = allow_docker_host_gateway
            && host.eq_ignore_ascii_case("host.docker.internal")
            && ip == IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 65, 254));

        let is_unsafe = if is_docker_gateway_ip {
            false
        } else {
            match ip {
                IpAddr::V4(ipv4) => is_unsafe_ipv4(ipv4, block_cloud_metadata),
                IpAddr::V6(ipv6) => is_unsafe_ipv6(ipv6, block_cloud_metadata),
            }
        };

        if ip.is_loopback() || is_unsafe {
            return Err(format!(
                "Upstream hostname '{}' resolved to prohibited IP address '{}'",
                host, ip
            ));
        }
    }

    Ok(())
}

/// Check whether an IPv4 address belongs to a non-public range.
fn is_unsafe_ipv4(ip: std::net::Ipv4Addr, block_cloud_metadata: bool) -> bool {
    let octets = ip.octets();

    ip.is_private()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip == std::net::Ipv4Addr::BROADCAST
        || ip.is_link_local() && block_cloud_metadata
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 198 && (18..=19).contains(&octets[1]))
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

/// Check whether an IPv6 address belongs to a non-public range.
fn is_unsafe_ipv6(ip: std::net::Ipv6Addr, block_cloud_metadata: bool) -> bool {
    let segments = ip.segments();

    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_unsafe_ipv4(ipv4, block_cloud_metadata);
    }

    ip.is_unique_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (block_cloud_metadata && ip.is_unicast_link_local())
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x3fff && segments[1] & 0xf000 == 0)
        || segments[0] == 0x2002
        || (segments[0] == 0x2001 && segments[1] == 0)
}

#[cfg(test)]
mod dns_validation_tests {
    use super::*;

    fn socket_addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn test_public_ip_is_allowed() {
        let addresses = vec![socket_addr("93.184.216.34:443")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_ok());
    }

    #[test]
    fn test_loopback_ip_is_blocked() {
        let addresses = vec![socket_addr("127.0.0.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_private_ipv4_is_blocked() {
        let addresses = vec![socket_addr("192.168.1.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_cloud_metadata_ip_is_blocked() {
        let addresses = vec![socket_addr("169.254.169.254:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv6_loopback_is_blocked() {
        let addresses = vec![socket_addr("[::1]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv6_documentation_range_is_blocked() {
        let addresses = vec![socket_addr("[3fff::1]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv6_6to4_range_is_blocked() {
        let addresses = vec![socket_addr("[2002:c0a8:0101::1]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv6_teredo_range_is_blocked() {
        let addresses = vec![socket_addr("[2001:0000:4136:e378:8000:63bf:3fff:fdd2]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_shared_ipv4_range_is_blocked() {
        let addresses = vec![socket_addr("100.64.0.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_reserved_ipv4_range_is_blocked() {
        let addresses = vec![socket_addr("240.0.0.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv4_mapped_ipv6_loopback_is_blocked() {
        let addresses = vec![socket_addr("[::ffff:127.0.0.1]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv4_documentation_ranges_are_blocked() {
        let test_addresses = ["192.0.2.1:80", "198.51.100.1:80", "203.0.113.1:80"];

        for address in test_addresses {
            let addresses = vec![socket_addr(address)];

            assert!(
                validate_resolved_addresses_with_docker_gateway(
                    "example.com",
                    &addresses,
                    true,
                    false,
                )
                .is_err(),
                "Expected {} to be blocked",
                address
            );
        }
    }

    #[test]
    fn test_ipv4_benchmarking_range_is_blocked() {
        let test_addresses = ["198.18.0.1:80", "198.19.255.254:80"];

        for address in test_addresses {
            let addresses = vec![socket_addr(address)];

            assert!(
                validate_resolved_addresses_with_docker_gateway(
                    "example.com",
                    &addresses,
                    true,
                    false,
                )
                .is_err(),
                "Expected {} to be blocked",
                address
            );
        }
    }

    #[test]
    fn test_ipv4_protocol_assignment_range_is_blocked() {
        let addresses = vec![socket_addr("192.0.0.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_ipv4_deprecated_relay_range_is_blocked() {
        let addresses = vec![socket_addr("192.88.99.1:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_docker_gateway_private_ip_allowed_when_enabled() {
        let addresses = vec![socket_addr("192.168.65.254:11434")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "host.docker.internal",
            &addresses,
            true,
            true,
        )
        .is_ok());
    }

    #[test]
    fn test_docker_gateway_private_ip_blocked_when_disabled() {
        let addresses = vec![socket_addr("192.168.65.254:11434")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "host.docker.internal",
            &addresses,
            true,
            false,
        )
        .is_err());
    }

    #[test]
    fn test_other_hostname_private_ip_blocked_when_docker_enabled() {
        let addresses = vec![socket_addr("192.168.65.254:11434")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            true,
        )
        .is_err());
    }

    #[test]
    fn test_other_private_ip_blocked_for_docker_hostname() {
        let addresses = vec![socket_addr("192.168.1.10:11434")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "host.docker.internal",
            &addresses,
            true,
            true,
        )
        .is_err());
    }

    #[test]
    fn test_docker_gateway_metadata_ip_still_blocked() {
        let addresses = vec![socket_addr("169.254.169.254:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "host.docker.internal",
            &addresses,
            true,
            true,
        )
        .is_err());
    }

    #[test]
    fn test_ipv6_2001_db8_documentation_range_is_blocked() {
        let addresses = vec![socket_addr("[2001:db8::1]:80")];

        assert!(validate_resolved_addresses_with_docker_gateway(
            "example.com",
            &addresses,
            true,
            false,
        )
        .is_err());
    }
}
