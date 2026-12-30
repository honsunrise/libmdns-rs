//! Pure-Rust integration and E2E tests for `libmdns-rs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use libmdns_rs::service::collect_resolved_events;
use libmdns_rs::types::validate_txt_packet_size;
use libmdns_rs::{
    DaemonHandle, MdnsRegisterConfig, resolve_once_on_port, validate_instance_name, validate_service_type,
    validate_txt_records,
};
#[cfg(target_os = "linux")]
use libmdns_rs::{MdnsAddressFamilies, resolve_once_on_port_with_families};
use mdns_sd::{DaemonStatus, ServiceDaemon, ServiceEvent};

fn test_service_type(tag: &str) -> String {
    let pid_mod = std::process::id() % 10_000;
    format!("_n{tag}{pid_mod}._tcp.local.")
}

fn new_current_thread_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
}

#[cfg(target_os = "linux")]
fn linux_udp_port_is_bound(port: u16) -> bool {
    let suffix = format!(":{port:04X}");
    ["/proc/net/udp", "/proc/net/udp6"].into_iter().any(|path| {
        std::fs::read_to_string(path).is_ok_and(|content| {
            content.lines().skip(1).any(|line| {
                line.split_whitespace()
                    .nth(1)
                    .is_some_and(|local_addr| local_addr.ends_with(&suffix))
            })
        })
    })
}

fn encode_dns_name(buf: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        buf.push(u8::try_from(label.len()).expect("DNS label <= 63 bytes"));
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

fn push_dns_rr(buf: &mut Vec<u8>, name: &str, rr_type: u16, rr_class: u16, ttl: u32, rdata: &[u8]) {
    encode_dns_name(buf, name);
    buf.extend_from_slice(&rr_type.to_be_bytes());
    buf.extend_from_slice(&rr_class.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("rdata <= u16::MAX")
            .to_be_bytes(),
    );
    buf.extend_from_slice(rdata);
}

fn build_v4_mdns_response(
    service_type: &str,
    fullname: &str,
    host_name: &str,
    port: u16,
    ipv4: std::net::Ipv4Addr,
    ttl: u32,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, ttl, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, ttl, &srv_rdata);

    push_dns_rr(&mut pkt, fullname, 16, 0x8001, ttl, &[0x00]);
    push_dns_rr(&mut pkt, host_name, 1, 0x8001, ttl, &ipv4.octets());
    pkt
}

fn build_ptr_goodbye(service_type: &str, fullname: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, 0, &ptr_rdata);
    pkt
}

fn build_v4_mdns_response_split_ttl(
    service_type: &str,
    fullname: &str,
    host_name: &str,
    port: u16,
    ipv4: std::net::Ipv4Addr,
    ptr_ttl: u32,
    srv_ttl: u32,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, ptr_ttl, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, srv_ttl, &srv_rdata);

    push_dns_rr(&mut pkt, fullname, 16, 0x8001, ptr_ttl, &[0x00]);
    push_dns_rr(&mut pkt, host_name, 1, 0x8001, 120, &ipv4.octets());
    pkt
}

fn build_v4_host_a_response(host_name: &str, ipv4: std::net::Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    // Standard IN class without cache-flush so the new IP is added alongside existing host IPs.
    push_dns_rr(&mut pkt, host_name, 1, 0x0001, ttl, &ipv4.octets());
    pkt
}

fn build_v4_srv_only_response(fullname: &str, host_name: &str, port: u16, ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, ttl, &srv_rdata);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_v4_mdns_response_custom_ttls(
    service_type: &str,
    fullname: &str,
    host_name: &str,
    port: u16,
    ipv4: std::net::Ipv4Addr,
    txt_entries: &[&[u8]],
    ptr_ttl: u32,
    srv_ttl: u32,
    txt_ttl: u32,
    a_ttl: u32,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, ptr_ttl, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, srv_ttl, &srv_rdata);

    let mut txt_rdata = Vec::new();
    if txt_entries.is_empty() {
        txt_rdata.push(0x00);
    } else {
        for entry in txt_entries {
            txt_rdata.push(u8::try_from(entry.len()).expect("txt entry <= 255"));
            txt_rdata.extend_from_slice(entry);
        }
    }
    push_dns_rr(&mut pkt, fullname, 16, 0x8001, txt_ttl, &txt_rdata);
    push_dns_rr(&mut pkt, host_name, 1, 0x8001, a_ttl, &ipv4.octets());
    pkt
}

fn build_ptr_only_response(service_type: &str, fullname: &str, ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, ttl, &ptr_rdata);
    pkt
}

fn joined_v4_addrs_for_port(port: u16) -> Vec<std::net::Ipv4Addr> {
    let probe = ServiceDaemon::new_with_port(port).expect("start probe daemon");
    let addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!addrs.is_empty(), "expected at least one joined IPv4 interface");
    addrs
}

fn build_ptr_srv_no_addr_response(
    service_type: &str,
    fullname: &str,
    host_name: &str,
    port: u16,
    ptr_ttl: u32,
    srv_ttl: u32,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, ptr_ttl, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, srv_ttl, &srv_rdata);
    pkt
}

fn build_txt_only_response(fullname: &str, txt_entries: &[&[u8]], ttl: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut txt_rdata = Vec::new();
    if txt_entries.is_empty() {
        txt_rdata.push(0x00);
    } else {
        for entry in txt_entries {
            txt_rdata.push(u8::try_from(entry.len()).expect("txt entry <= 255"));
            txt_rdata.extend_from_slice(entry);
        }
    }
    push_dns_rr(&mut pkt, fullname, 16, 0x8001, ttl, &txt_rdata);
    pkt
}

#[test]
fn validation_rejects_malformed_inputs_and_accepts_valid_inputs() {
    assert_eq!(validate_service_type("_http._tcp.local").unwrap(), "_http._tcp.local.");
    assert_eq!(validate_service_type("_chat._udp.local.").unwrap(), "_chat._udp.local.");
    assert_eq!(validate_service_type("_HTTP._TCP.LOCAL").unwrap(), "_http._tcp.local.");
    assert_eq!(validate_service_type("_Foo-Bar._Udp.Local.").unwrap(), "_foo-bar._udp.local.");

    assert!(validate_service_type("").is_err());
    assert!(validate_service_type("http._tcp.local.").is_err());
    assert!(validate_service_type("_12345._tcp.local.").is_err());
    assert!(validate_service_type("_-bad._tcp.local.").is_err());
    assert!(validate_service_type("_foo--bar._tcp.local.").is_err());
    assert!(validate_service_type("_thisnameiswaytoolong._tcp.local.").is_err());
    assert!(validate_service_type("_http._sctp.local.").is_err());

    assert!(validate_instance_name("my-printer").is_ok());
    assert!(validate_instance_name("").is_err());
    assert!(validate_instance_name(&"a".repeat(64)).is_err());
    assert!(validate_instance_name("bad\nname").is_err());

    let mut valid_txt = HashMap::new();
    valid_txt.insert("version".to_owned(), "1".to_owned());
    valid_txt.insert("proto".to_owned(), "ws".to_owned());
    assert!(validate_txt_records(&valid_txt).is_ok());

    let mut bad_eq = HashMap::new();
    bad_eq.insert("a=b".to_owned(), "1".to_owned());
    assert!(validate_txt_records(&bad_eq).is_err());

    let mut dup_case = HashMap::new();
    dup_case.insert("Version".to_owned(), "1".to_owned());
    dup_case.insert("version".to_owned(), "2".to_owned());
    assert_eq!(validate_txt_records(&dup_case).unwrap_err().code(), "EINVAL");

    let mut too_long = HashMap::new();
    too_long.insert("key".to_owned(), "x".repeat(252));
    assert!(validate_txt_records(&too_long).is_err());
}

#[test]
fn real_mdns_register_browse_resolve_and_unregister() {
    let service_type = test_service_type("e2e");
    let test_port = 5539;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser mDNS daemon");
    let browser = DaemonHandle::bind_port(test_port).expect("bind browser mDNS daemon");

    let (_, rx) = browser.browse(&service_type).expect("start browse");

    let mut txt = HashMap::new();
    txt.insert("version".to_owned(), "1".to_owned());
    txt.insert("proto".to_owned(), "ws".to_owned());

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "nsh-peer-a".to_owned(),
            port: 48_123,
            host_name: Some("nsh-test-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt),
        })
        .expect("register service");

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut resolved_service = None;
    while Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceResolved(info)) = rx.recv_timeout(Duration::from_millis(100))
            && info.fullname == registered.fullname
        {
            resolved_service = Some(info);
            break;
        }
    }

    let resolved = resolved_service.expect("expected real mDNS ServiceResolved event");
    assert_eq!(resolved.port, 48_123);
    assert_eq!(resolved.txt_properties.get_property_val_str("version"), Some("1"));
    assert_eq!(resolved.txt_properties.get_property_val_str("proto"), Some("ws"));
    assert!(
        resolved
            .addresses
            .iter()
            .any(|addr| addr.to_ip_addr().to_string() == "127.0.0.1"),
        "expected 127.0.0.1 in resolved addresses: {:?}",
        resolved.addresses
    );

    advertiser
        .unregister(&registered.fullname)
        .expect("unregister service");

    let remove_deadline = Instant::now() + Duration::from_secs(4);
    let mut removed = false;
    while Instant::now() < remove_deadline {
        if let Ok(ServiceEvent::ServiceRemoved(_, fullname)) = rx.recv_timeout(Duration::from_millis(100))
            && fullname == registered.fullname
        {
            removed = true;
            break;
        }
    }
    assert!(removed, "expected ServiceRemoved event for {}", registered.fullname);

    let _ = browser.stop_browse(&service_type);
    browser.close();
    advertiser.close();
}

#[test]
fn resolve_once_discovers_advertised_service() {
    let service_type = test_service_type("res");
    let test_port = 5541;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser daemon");

    let mut txt = HashMap::new();
    txt.insert("role".to_owned(), "sync".to_owned());

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sync-node".to_owned(),
            port: 49_200,
            host_name: Some("sync-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt),
        })
        .expect("register service");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port");

    assert!(
        discovered.iter().any(|svc| {
            svc.fullname == registered.fullname
                && svc.port == 49_200
                && svc.txt.get("role").map(String::as_str) == Some("sync")
                && svc.txt_raw.get("role") == Some(&Some(b"sync".to_vec()))
        }),
        "expected `{}` in discovered services: {discovered:?}",
        registered.fullname
    );

    advertiser.close();
}

#[test]
fn daemon_close_under_command_queue_pressure_shuts_down_cleanly() {
    let service_type = test_service_type("cls");
    let test_port = 5547;
    let advertiser = Arc::new(DaemonHandle::bind_port(test_port).expect("bind advertiser"));

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "pressure-node".to_owned(),
            port: 49_202,
            host_name: Some("pressure-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register service");

    let mut workers = Vec::new();
    for worker_idx in 0..4 {
        let daemon = Arc::clone(&advertiser);
        workers.push(std::thread::spawn(move || {
            for i in 0..40 {
                let ty = format!("_p{worker_idx}n{i}._tcp.local.");
                let _ = daemon.browse(&ty);
                let _ = daemon.stop_browse(&ty);
            }
        }));
    }

    std::thread::sleep(Duration::from_millis(2));
    advertiser.close();
    assert!(advertiser.is_closed());

    for worker in workers {
        worker.join().expect("join queue pressure worker");
    }
    drop(advertiser);

    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        while linux_udp_port_is_bound(test_port) {
            assert!(
                Instant::now() < deadline,
                "UDP port {test_port} remained bound after DaemonHandle::close under queue pressure"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(600)))
        .expect("resolve after close");
    assert!(
        !discovered.iter().any(|svc| svc.fullname == registered.fullname),
        "closed advertiser should no longer respond to queries: {discovered:?}"
    );
}

#[test]
fn cancelling_resolve_once_releases_daemon_and_socket_immediately() {
    let service_type = test_service_type("cnc");
    let test_port = 5551;
    let rt = new_current_thread_rt();

    rt.block_on(async {
        let task = tokio::spawn({
            let service_type = service_type.clone();
            async move { resolve_once_on_port(&service_type, test_port, Duration::from_secs(60)).await }
        });

        #[cfg(target_os = "linux")]
        {
            let bind_deadline = Instant::now() + Duration::from_secs(3);
            while !linux_udp_port_is_bound(test_port) {
                assert!(Instant::now() < bind_deadline, "expected resolve_once to bind port {test_port}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        #[cfg(not(target_os = "linux"))]
        tokio::time::sleep(Duration::from_millis(150)).await;

        #[cfg(target_os = "linux")]
        let cancel_start = Instant::now();
        task.abort();
        let _ = task.await;

        #[cfg(target_os = "linux")]
        {
            let release_deadline = Instant::now() + Duration::from_secs(3);
            while linux_udp_port_is_bound(test_port) {
                assert!(
                    Instant::now() < release_deadline,
                    "UDP port {test_port} leaked after cancelling resolve_once_on_port"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                cancel_start.elapsed() < Duration::from_secs(3),
                "cancelled resolve_once took too long to release daemon: {:?}",
                cancel_start.elapsed()
            );
        }
    });
}

#[test]
fn case_insensitive_duplicate_txt_keys_rejected_with_einval() {
    let service_type = test_service_type("txt");
    let test_port = 5563;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");

    let mut duplicate_txt = HashMap::new();
    duplicate_txt.insert("Version".to_owned(), "1".to_owned());
    duplicate_txt.insert("version".to_owned(), "2".to_owned());

    let err = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "dup-txt-node".to_owned(),
            port: 49_208,
            host_name: Some("txt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(duplicate_txt),
        })
        .unwrap_err();
    assert_eq!(err.code(), "EINVAL");

    let mut single_txt = HashMap::new();
    single_txt.insert("Version".to_owned(), "1".to_owned());
    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "unique-txt-node".to_owned(),
            port: 49_209,
            host_name: Some("txt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(single_txt),
        })
        .expect("unique TXT key should register");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve unique TXT service");
    let svc = discovered
        .into_iter()
        .find(|svc| svc.fullname == registered.fullname)
        .expect("expected registered service");
    assert_eq!(svc.txt.get("Version").map(String::as_str), Some("1"));
    assert_eq!(svc.txt_raw.get("Version"), Some(&Some(b"1".to_vec())));

    advertiser.close();
}

#[test]
fn uppercase_local_hostname_does_not_duplicate_local_suffix() {
    let service_type = test_service_type("hst");
    let test_port = 5567;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");

    let cases = [
        ("desk-lower", "DeskA.local.", "DeskA.local."),
        ("desk-upper-dot", "DeskB.LOCAL.", "DeskB.local."),
        ("desk-mixed-nodot", "DeskC.Local", "DeskC.local."),
    ];

    let mut expected_hosts = HashMap::new();
    for (instance, input_host, expected_host) in cases {
        let registered = advertiser
            .register(&MdnsRegisterConfig {
                service_type: service_type.clone(),
                instance_name: instance.to_owned(),
                port: 49_211,
                host_name: Some(input_host.to_owned()),
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                txt: None,
            })
            .expect("register hostname case");
        assert_eq!(registered.hostname, expected_host);
        assert!(
            !registered
                .hostname
                .to_ascii_lowercase()
                .ends_with(".local.local."),
            "hostname duplicated .local. suffix: {}",
            registered.hostname
        );
        expected_hosts.insert(registered.fullname, expected_host.to_owned());
    }

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(2000)))
        .expect("resolve hostname cases");

    for (fullname, expected_host) in expected_hosts {
        let svc = discovered
            .iter()
            .find(|svc| svc.fullname == fullname)
            .unwrap_or_else(|| panic!("expected resolved service `{fullname}` in {discovered:?}"));
        assert!(
            svc.hostname.eq_ignore_ascii_case(&expected_host),
            "expected SRV host `{expected_host}`, got `{}`",
            svc.hostname
        );
        assert!(
            !svc.hostname.to_ascii_lowercase().ends_with(".local.local."),
            "resolved SRV host duplicated .local. suffix: {}",
            svc.hostname
        );
    }

    advertiser.close();
}

#[test]
fn collect_resolved_events_returns_eio_on_unexpected_channel_close() {
    let empty_type = test_service_type("emp");
    let test_port = 5579;
    let rt = new_current_thread_rt();

    // Control: normal timeout with no services still returns Ok(empty).
    let empty = rt
        .block_on(resolve_once_on_port(&empty_type, test_port, Duration::from_millis(200)))
        .expect("normal no-service timeout should return Ok(vec![])");
    assert!(empty.is_empty());

    // Unexpected stop/close before deadline must return EIO (MdnsError::Daemon).
    let overflow_type = test_service_type("ovf");
    let daemon = Arc::new(DaemonHandle::bind_port(test_port).expect("bind daemon"));
    let (normalized, rx) = daemon.browse(&overflow_type).expect("browse");

    let stop_daemon = Arc::clone(&daemon);
    let stop_type = normalized.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let _ = stop_daemon.stop_browse(&stop_type);
    });

    let err = rt
        .block_on(collect_resolved_events(&normalized, &rx, Duration::from_secs(5)))
        .expect_err("unexpected browse stop before deadline must fail");
    assert_eq!(err.code(), "EIO");

    // Simultaneous readiness: channel disconnects before deadline while future is not polled,
    // then polling resumes only AFTER the deadline has already elapsed. Every iteration must
    // return EIO regardless of `tokio::select!` branch polling order.
    for iter in 0..16 {
        let race_type = test_service_type(&format!("rc{iter}"));
        let (race_norm, race_rx) = daemon
            .browse(&race_type)
            .expect("browse for simultaneous readiness");

        let race_res = rt.block_on(async {
            let mut fut = Box::pin(collect_resolved_events(&race_norm, &race_rx, Duration::from_millis(80)));

            // Poll once so the timer and receiver futures are registered and pending.
            let initial_poll = std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
            assert!(
                initial_poll.is_pending(),
                "iteration {iter}: initial poll must be Pending before stop/timeout"
            );

            daemon
                .stop_browse(&race_norm)
                .expect("stop_browse to disconnect receiver");
            let wait_disconnect = Instant::now() + Duration::from_secs(2);
            while !race_rx.is_disconnected() {
                assert!(
                    Instant::now() < wait_disconnect,
                    "iteration {iter}: expected receiver to disconnect after stop_browse"
                );
                std::thread::sleep(Duration::from_millis(5));
            }

            // Advance wall-clock past the 80ms deadline without polling `fut`, making both
            // the timeout branch and the disconnected receiver ready simultaneously.
            std::thread::sleep(Duration::from_millis(120));

            fut.await
        });

        let race_err =
            race_res.expect_err("disconnected channel ready alongside expired deadline must return EIO");
        assert_eq!(
            race_err.code(),
            "EIO",
            "iteration {iter}: expected EIO on simultaneous timeout + disconnect"
        );
    }

    daemon.close();
}

#[test]
fn oversized_txt_record_rejected_with_einval_and_large_valid_txt_roundtrips() {
    let service_type = test_service_type("big");
    let test_port = 5581;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");

    // 36 * (1 + 3 + 1 + 251) = 9216 bytes > 8952-byte IPv6 mDNS UDP ceiling.
    let mut oversized = HashMap::new();
    for i in 0..36 {
        oversized.insert(format!("k{i:02}"), "x".repeat(251));
    }
    assert_eq!(validate_txt_records(&oversized).unwrap_err().code(), "EINVAL");

    let reg_err = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "oversized-txt".to_owned(),
            port: 49_430,
            host_name: Some("big-txt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(oversized),
        })
        .unwrap_err();
    assert_eq!(reg_err.code(), "EINVAL");

    // Boundary case: RDATA <= 8930 bytes, yet header + owner name + RR fixed + RDATA > 8952.
    let mut boundary_overflow = HashMap::new();
    for i in 0..34 {
        boundary_overflow.insert(format!("k{i:02}"), "x".repeat(251));
    }
    boundary_overflow.insert("pad".to_owned(), "y".repeat(215));
    assert!(validate_txt_records(&boundary_overflow).is_ok());
    assert_eq!(
        validate_txt_packet_size(&service_type, "boundary-instance-name", &boundary_overflow)
            .unwrap_err()
            .code(),
        "EINVAL"
    );
    let boundary_err = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "boundary-instance-name".to_owned(),
            port: 49_431,
            host_name: Some("big-txt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(boundary_overflow),
        })
        .unwrap_err();
    assert_eq!(boundary_err.code(), "EINVAL");

    // Valid multi-entry 255-byte TXT entries round-trip end-to-end.
    let mut valid_large = HashMap::new();
    for i in 0..4 {
        valid_large.insert(format!("k{i:02}"), "v".repeat(251));
    }
    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-large-txt".to_owned(),
            port: 49_432,
            host_name: Some("big-txt-ok.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(valid_large.clone()),
        })
        .expect("register valid multi-entry 255-byte TXT");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve valid large TXT service");
    let svc = discovered
        .into_iter()
        .find(|svc| svc.fullname == registered.fullname)
        .expect("expected valid large TXT service to resolve");
    assert_eq!(svc.txt, valid_large);

    advertiser.close();
}

#[test]
fn concurrent_sibling_unregister_and_update_during_reannounce_never_resurrects_or_reverts() {
    let service_type = test_service_type("resr");
    let test_port = 5585;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");

    // Part A: unregistering B and C during A's re-announce windows must never resurrect them.
    let reg_a = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "resurrect-a".to_owned(),
            port: 49_501,
            host_name: Some("resurrect-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register A");
    let reg_b = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "resurrect-b".to_owned(),
            port: 49_502,
            host_name: Some("resurrect-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register B");
    let reg_c = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "resurrect-c".to_owned(),
            port: 49_503,
            host_name: Some("resurrect-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register C");

    advertiser.unregister(&reg_a.fullname).expect("unregister A");
    std::thread::sleep(Duration::from_millis(140));
    advertiser.unregister(&reg_b.fullname).expect("unregister B");
    std::thread::sleep(Duration::from_millis(500));
    advertiser.unregister(&reg_c.fullname).expect("unregister C");

    // Wait past all 3 sibling re-announce taps (+220ms, +770ms, +1150ms).
    std::thread::sleep(Duration::from_millis(1400));

    let rt = new_current_thread_rt();
    let discovered_after_unreg = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve after concurrent sibling unregisters");
    assert!(
        discovered_after_unreg.is_empty(),
        "unregistered siblings must not be resurrected by deferred re-announcement: {discovered_after_unreg:?}"
    );

    // Part B: updating B's port & TXT during A's re-announce windows must never revert to old config.
    let update_type = test_service_type("upd");
    let reg_a2 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: update_type.clone(),
            instance_name: "upd-a".to_owned(),
            port: 49_510,
            host_name: Some("update-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register A2");
    let mut txt_v1 = HashMap::new();
    txt_v1.insert("ver".to_owned(), "1".to_owned());
    let reg_b2_v1 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: update_type.clone(),
            instance_name: "upd-b".to_owned(),
            port: 49_511,
            host_name: Some("update-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt_v1),
        })
        .expect("register B2 v1");

    advertiser.unregister(&reg_a2.fullname).expect("unregister A2");
    std::thread::sleep(Duration::from_millis(100));

    let mut txt_v2 = HashMap::new();
    txt_v2.insert("ver".to_owned(), "2".to_owned());
    let reg_b2_v2 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: update_type.clone(),
            instance_name: "upd-b".to_owned(),
            port: 49_512,
            host_name: Some("update-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt_v2),
        })
        .expect("update B2 to v2");
    assert_eq!(reg_b2_v1.fullname, reg_b2_v2.fullname);

    // Wait past all 3 sibling re-announce taps.
    std::thread::sleep(Duration::from_millis(1500));

    let discovered_after_update = rt
        .block_on(resolve_once_on_port(&update_type, test_port, Duration::from_millis(1200)))
        .expect("resolve after sibling update");
    let svc = discovered_after_update
        .iter()
        .find(|svc| svc.fullname == reg_b2_v2.fullname)
        .expect("updated sibling B2 should remain discoverable");
    assert_eq!(svc.port, 49_512, "deferred re-announce must not overwrite updated port");
    assert_eq!(
        svc.txt.get("ver").map(String::as_str),
        Some("2"),
        "deferred re-announce must not overwrite updated TXT"
    );

    advertiser.close();
}

#[test]
fn unicode_case_folded_unregister_does_not_resurrect_service() {
    let service_type = test_service_type("uni");
    let test_port = 5587;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");

    let reg_ecole = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "École".to_owned(),
            port: 49_530,
            host_name: Some("unicode-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register École");

    let reg_peer = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "peer".to_owned(),
            port: 49_531,
            host_name: Some("unicode-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register peer");

    // Unregister École using Unicode-lowercased fullname (matches upstream mdns-sd `to_lowercase()`).
    let lower_ecole = format!("école.{service_type}");
    assert_ne!(reg_ecole.fullname, lower_ecole);
    advertiser
        .unregister(&lower_ecole)
        .expect("unregister École via Unicode lowercase fullname");

    // Unregistering peer must NOT re-publish École as a lingering sibling.
    advertiser
        .unregister(&reg_peer.fullname)
        .expect("unregister peer");

    // Wait past all sibling re-announce taps.
    std::thread::sleep(Duration::from_millis(1600));

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve after Unicode unregister");
    assert!(
        discovered.is_empty(),
        "neither École nor peer should remain after unregister: {discovered:?}"
    );

    // Control: exact fullname and ASCII case-folded unregister both work cleanly.
    let reg_ascii = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "AlphaNode".to_owned(),
            port: 49_532,
            host_name: Some("unicode-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register AlphaNode");
    advertiser
        .unregister(&reg_ascii.fullname.to_ascii_lowercase())
        .expect("unregister AlphaNode via ASCII lowercase");

    advertiser.close();
}

#[test]
fn resolve_once_deduplicates_case_variant_instances_and_ignores_stale_removal() {
    let service_type = test_service_type("ded");
    let test_port = 5589;

    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!joined_v4_addrs.is_empty(), "expected at least one joined IPv4 interface");

    let upper_name = format!("Printer.{service_type}");
    let lower_name = format!("printer.{service_type}");
    let upper_pkt = build_v4_mdns_response(
        &service_type,
        &upper_name,
        "printer-dedup.local.",
        49_601,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let lower_pkt = build_v4_mdns_response(
        &service_type,
        &lower_name,
        "printer-dedup.local.",
        49_602,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let stale_goodbye = build_ptr_goodbye(&service_type, &upper_name);

    let rt = new_current_thread_rt();

    // Part A: Printer (49601) -> printer (49602) -> stale goodbye for Printer must keep printer (49602).
    let sender_a = std::thread::spawn({
        let upper_pkt = upper_pkt.clone();
        let lower_pkt = lower_pkt.clone();
        let stale_goodbye = stale_goodbye.clone();
        let joined_v4_addrs = joined_v4_addrs.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&upper_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&lower_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&stale_goodbye);
        }
    });

    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(2200)))
        .expect("resolve_once_on_port with case-variant updates");
    sender_a.join().expect("join sender A");

    assert_eq!(
        discovered.len(),
        1,
        "case-variant updates for the same DNS-SD instance must deduplicate to 1 result: {discovered:?}"
    );
    assert_eq!(discovered[0].fullname, lower_name);
    assert_eq!(discovered[0].port, 49_602);

    // Part B: goodbye for the current spelling removes the entry.
    let current_goodbye = build_ptr_goodbye(&service_type, &lower_name);
    let sender_b = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&upper_pkt);
            std::thread::sleep(Duration::from_millis(180));
            transmit(&lower_pkt);
            std::thread::sleep(Duration::from_millis(180));
            transmit(&current_goodbye);
        }
    });
    let discovered_b = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(2200)))
        .expect("resolve_once_on_port after current-spelling goodbye");
    sender_b.join().expect("join sender B");

    assert!(
        discovered_b.is_empty(),
        "goodbye for the current active spelling should remove the service: {discovered_b:?}"
    );
}

#[test]
fn resolve_once_honors_case_variant_goodbye_without_intermediate_update() {
    let service_type = test_service_type("cvg");
    let test_port = 5593;

    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!joined_v4_addrs.is_empty(), "expected at least one joined IPv4 interface");

    let rt = new_current_thread_rt();

    // Case A: `Printer` resolved -> `goodbye(printer)` (no intermediate re-resolve) must remove it.
    // Case B: `printer` resolved -> `goodbye(Printer)` (reverse case, no intermediate re-resolve) must remove it.
    for (label, initial_inst, goodbye_inst, port) in [
        ("upper-to-lower", "PrinterA", "printera", 49_710u16),
        ("lower-to-upper", "printerb", "PrinterB", 49_711u16),
    ] {
        let initial_full = format!("{initial_inst}.{service_type}");
        let goodbye_full = format!("{goodbye_inst}.{service_type}");
        let announce_pkt = build_v4_mdns_response(
            &service_type,
            &initial_full,
            "cvg-host.local.",
            port,
            std::net::Ipv4Addr::LOCALHOST,
            120,
        );
        let goodbye_pkt = build_ptr_goodbye(&service_type, &goodbye_full);

        let sender = std::thread::spawn({
            let joined_v4_addrs = joined_v4_addrs.clone();
            move || {
                let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
                let transmit = |pkt: &[u8]| {
                    for v4_addr in &joined_v4_addrs {
                        if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                            let _ = sock.set_multicast_loop_v4(true);
                            let _ = sock.send_to(pkt, dest);
                        }
                    }
                };
                std::thread::sleep(Duration::from_millis(150));
                transmit(&announce_pkt);
                std::thread::sleep(Duration::from_millis(200));
                transmit(&goodbye_pkt);
            }
        });

        let discovered = rt
            .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(2200)))
            .expect("resolve_once_on_port for case-variant goodbye");
        sender.join().expect("join sender thread");

        assert!(
            discovered.is_empty(),
            "case `{label}`: case-variant goodbye `{goodbye_full}` must remove `{initial_full}`, got {discovered:?}"
        );
    }
}

#[test]
fn resolve_once_ignores_multiple_expiry_events_for_superseded_spelling() {
    let service_type = test_service_type("mxe");
    let test_port = 5601;

    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!joined_v4_addrs.is_empty());

    let upper_name = format!("PrinterM.{service_type}");
    let lower_name = format!("printerm.{service_type}");
    // Old spelling has SRV TTL = 2s and PTR TTL = 4s so mdns-sd emits TWO separate
    // ServiceRemoved events for `PrinterM` during the 5.2s resolve window.
    let old_pkt = build_v4_mdns_response_split_ttl(
        &service_type,
        &upper_name,
        "mxe-host.local.",
        49_830,
        std::net::Ipv4Addr::LOCALHOST,
        4,
        2,
    );
    let new_pkt = build_v4_mdns_response(
        &service_type,
        &lower_name,
        "mxe-host.local.",
        49_831,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );

    let sender = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&old_pkt);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&new_pkt);
    });

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(5200)))
        .expect("resolve_once_on_port across both SRV and PTR expiry");
    sender.join().expect("join sender");

    assert_eq!(
        discovered.len(),
        1,
        "multiple expiry events for superseded spelling must not delete active record: {discovered:?}"
    );
    assert_eq!(discovered[0].fullname, lower_name);
    assert_eq!(discovered[0].port, 49_831);
}

#[cfg(debug_assertions)]
#[test]
fn daemon_handle_is_closed_detects_unexpected_upstream_exit() {
    let conflict_type = test_service_type("icl");
    let test_port = 5605;

    let peer = DaemonHandle::bind_port(test_port).expect("bind peer");
    assert!(!peer.is_closed());
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_850,
        host_name: Some("icl-peer.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register peer");
    std::thread::sleep(Duration::from_millis(1200));

    let victim = DaemonHandle::bind_port(test_port).expect("bind victim");
    assert!(!victim.is_closed());
    victim
        .register(&MdnsRegisterConfig {
            service_type: conflict_type,
            instance_name: "node (4294967295)".to_owned(),
            port: 49_851,
            host_name: Some("icl-victim.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register conflicting victim");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !victim.is_closed() {
        assert!(
            Instant::now() < deadline,
            "DaemonHandle::is_closed() must detect unexpected upstream daemon thread exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert!(!peer.is_closed());
    peer.close();
    assert!(peer.is_closed());
}

#[test]
fn default_hostname_uses_system_hostname_not_hardcoded_fallback() {
    let service_type = test_service_type("dhn");
    let test_port = 5609;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");

    let registered = daemon
        .register(&MdnsRegisterConfig {
            service_type,
            instance_name: "default-host-node".to_owned(),
            port: 49_870,
            host_name: None,
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register with default system hostname");

    assert!(registered.hostname.ends_with(".local."));
    if let Ok(output) = std::process::Command::new("hostname").output()
        && output.status.success()
        && let Ok(raw) = String::from_utf8(output.stdout)
    {
        let trimmed = raw.trim();
        let expected_prefix: String = trimmed
            .trim_end_matches('.')
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            .collect();
        if !expected_prefix.is_empty() && !expected_prefix.eq_ignore_ascii_case("nsh-host") {
            assert_ne!(
                registered.hostname, "nsh-host.local.",
                "default hostname should use real system hostname `{trimmed}`"
            );
            assert!(
                registered
                    .hostname
                    .to_ascii_lowercase()
                    .starts_with(expected_prefix.to_ascii_lowercase().trim_end_matches(".local")),
                "expected hostname `{}` to derive from system hostname `{trimmed}`",
                registered.hostname
            );
        }
    }

    daemon.close();
}

#[test]
fn resolve_once_preserves_superseded_spellings_across_removal_and_reappearance() {
    let service_type = test_service_type("sph");
    let test_port = 5617;

    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!joined_v4_addrs.is_empty());

    let spelling_a = format!("PrinterR6.{service_type}");
    let spelling_b = format!("printerr6.{service_type}");
    let spelling_c = format!("PRINTERR6.{service_type}");

    // A's PTR/SRV expire at ~4.15s (host A TTL=120s); B supersedes A at 0.35s and its
    // PTR/SRV expire at ~2.35s; C reappears at 2.65s (TTL=120s). Late expiry of A at ~4.15s
    // must NOT delete C.
    let pkt_a = build_v4_mdns_response_split_ttl(
        &service_type,
        &spelling_a,
        "sph-host.local.",
        49_901,
        std::net::Ipv4Addr::LOCALHOST,
        4,
        4,
    );
    let pkt_b = build_v4_mdns_response_split_ttl(
        &service_type,
        &spelling_b,
        "sph-host.local.",
        49_902,
        std::net::Ipv4Addr::LOCALHOST,
        2,
        2,
    );
    let pkt_c = build_v4_mdns_response(
        &service_type,
        &spelling_c,
        "sph-host.local.",
        49_903,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );

    let sender = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&pkt_a);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&pkt_b);
        std::thread::sleep(Duration::from_millis(2300));
        transmit(&pkt_c);
    });

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(5600)))
        .expect("resolve_once_on_port across 3-spelling history");
    sender.join().expect("join sender");

    assert_eq!(
        discovered.len(),
        1,
        "late expiry of earlier spelling `PrinterR6` after intermediate removal of `printerr6` must not erase `PRINTERR6`: {discovered:?}"
    );
    assert_eq!(discovered[0].fullname, spelling_c);
    assert_eq!(discovered[0].port, 49_903);
}

#[test]
fn resolve_once_shared_host_address_update_does_not_revive_superseded_spelling() {
    let service_type = test_service_type("sha");
    let test_port = 5625;

    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_addrs: Vec<std::net::Ipv4Addr> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(!joined_v4_addrs.is_empty());

    let host_name = "sha-shared-host.local.";
    let upper_name = format!("PrinterSha.{service_type}");
    let lower_name = format!("printersha.{service_type}");

    let old_pkt = build_v4_mdns_response_split_ttl(
        &service_type,
        &upper_name,
        host_name,
        49_601,
        std::net::Ipv4Addr::LOCALHOST,
        4,
        4,
    );
    let new_pkt = build_v4_mdns_response(
        &service_type,
        &lower_name,
        host_name,
        49_602,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let second_ip = std::net::Ipv4Addr::new(127, 0, 0, 2);
    let extra_a_pkt = build_v4_host_a_response(host_name, second_ip, 120);

    let rt = new_current_thread_rt();

    // Check both before (1.5s) and after (5.2s) the superseded 4s PTR/SRV expires:
    // adding a second A record on the shared host must NOT let `PrinterSha` (49601) overwrite
    // `printersha` (49602), and must update `printersha` with `127.0.0.2`.
    for (label, window_ms) in [("before-old-expiry", 1500u64), ("after-old-expiry", 5200u64)] {
        let sender = std::thread::spawn({
            let joined_v4_addrs = joined_v4_addrs.clone();
            let old_pkt = old_pkt.clone();
            let new_pkt = new_pkt.clone();
            let extra_a_pkt = extra_a_pkt.clone();
            move || {
                let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
                let transmit = |pkt: &[u8]| {
                    for v4_addr in &joined_v4_addrs {
                        if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                            let _ = sock.set_multicast_loop_v4(true);
                            let _ = sock.send_to(pkt, dest);
                        }
                    }
                };
                std::thread::sleep(Duration::from_millis(150));
                transmit(&old_pkt);
                std::thread::sleep(Duration::from_millis(200));
                transmit(&new_pkt);
                std::thread::sleep(Duration::from_millis(250));
                transmit(&extra_a_pkt);
            }
        });

        let discovered = rt
            .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(window_ms)))
            .expect("resolve_once_on_port with shared-host address update");
        sender.join().expect("join sender");

        assert_eq!(
            discovered.len(),
            1,
            "case `{label}`: expected exactly 1 deduplicated service, got {discovered:?}"
        );
        assert_eq!(
            discovered[0].fullname, lower_name,
            "case `{label}`: shared-host address refresh must not revive superseded `{upper_name}`"
        );
        assert_eq!(
            discovered[0].port, 49_602,
            "case `{label}`: active service port must remain 49602"
        );
        assert!(
            discovered[0].addresses.iter().any(|a| a == "127.0.0.2"),
            "case `{label}`: active service should reflect newly added host IP 127.0.0.2 in {:?}",
            discovered[0].addresses
        );
    }

    // Control: a genuine SRV port update on `PrinterSha` (49603) MUST still reactivate `PrinterSha`.
    let updated_upper_pkt = build_v4_mdns_response(
        &service_type,
        &upper_name,
        host_name,
        49_603,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let sender_ctrl = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&old_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&new_pkt);
            std::thread::sleep(Duration::from_millis(250));
            transmit(&updated_upper_pkt);
        }
    });
    let discovered_ctrl = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port with genuine SRV update on previous spelling");
    sender_ctrl.join().expect("join control sender");

    assert_eq!(discovered_ctrl.len(), 1);
    assert_eq!(discovered_ctrl[0].fullname, upper_name);
    assert_eq!(discovered_ctrl[0].port, 49_603);
}

#[test]
fn resolve_once_recovers_active_service_after_srv_or_address_expiry() {
    let test_port = 5629;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);
    let rt = new_current_thread_rt();

    // Part A: SRV expires at 2s (PTR/TXT/A TTL=120s), then original SRV returns at ~2.8s
    // without a new PTR/ServiceFound. Service must recover cleanly.
    let srv_type = test_service_type("srv");
    let srv_full = format!("srv-rec.{srv_type}");
    let srv_host = "srv-rec-host.local.";
    let srv_initial = build_v4_mdns_response_split_ttl(
        &srv_type,
        &srv_full,
        srv_host,
        49_960,
        std::net::Ipv4Addr::LOCALHOST,
        120,
        2,
    );
    let srv_restore = build_v4_srv_only_response(&srv_full, srv_host, 49_960, 120);

    let sender_srv = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&srv_initial);
            std::thread::sleep(Duration::from_millis(2650));
            transmit(&srv_restore);
        }
    });

    let discovered_srv = rt
        .block_on(resolve_once_on_port(&srv_type, test_port, Duration::from_millis(3800)))
        .expect("resolve_once_on_port after SRV expiry and recovery");
    sender_srv.join().expect("join SRV sender");

    assert_eq!(
        discovered_srv.len(),
        1,
        "service must recover after SRV expiry and SRV-only restoration: {discovered_srv:?}"
    );
    assert_eq!(discovered_srv[0].fullname, srv_full);
    assert_eq!(discovered_srv[0].port, 49_960);

    // Part B: A record expires at 2s (PTR/SRV/TXT TTL=120s), then A record returns at ~2.8s.
    let a_type = test_service_type("are");
    let a_full = format!("addr-rec.{a_type}");
    let a_host = "addr-rec-host.local.";
    let a_initial = build_v4_mdns_response_custom_ttls(
        &a_type,
        &a_full,
        a_host,
        49_961,
        std::net::Ipv4Addr::LOCALHOST,
        &[b"k=v"],
        120,
        120,
        120,
        2,
    );
    let a_restore = build_v4_host_a_response(a_host, std::net::Ipv4Addr::LOCALHOST, 120);

    let sender_a = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&a_initial);
        std::thread::sleep(Duration::from_millis(2650));
        transmit(&a_restore);
    });

    let discovered_a = rt
        .block_on(resolve_once_on_port(&a_type, test_port, Duration::from_millis(3800)))
        .expect("resolve_once_on_port after A-record expiry and recovery");
    sender_a.join().expect("join A sender");

    assert_eq!(
        discovered_a.len(),
        1,
        "service must recover after A-record expiry and A-only restoration: {discovered_a:?}"
    );
    assert_eq!(discovered_a[0].fullname, a_full);
    assert_eq!(discovered_a[0].port, 49_961);
}

#[test]
fn resolve_once_expired_txt_on_superseded_spelling_does_not_revive_old_port() {
    let service_type = test_service_type("txe");
    let test_port = 5631;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);
    let rt = new_current_thread_rt();

    let upper_name = format!("PrinterTxt.{service_type}");
    let lower_name = format!("printertxt.{service_type}");
    let old_host = "old-txt-host.local.";
    let new_host = "new-txt-host.local.";

    // Old spelling has short TXT TTL (2s) and non-empty TXT `version=1`; new spelling uses a
    // distinct host `new-txt-host.local.` and port 49602 (all TTL=120s).
    let old_pkt = build_v4_mdns_response_custom_ttls(
        &service_type,
        &upper_name,
        old_host,
        49_601,
        std::net::Ipv4Addr::LOCALHOST,
        &[b"version=1"],
        120,
        120,
        2,
        120,
    );
    let new_pkt = build_v4_mdns_response(
        &service_type,
        &lower_name,
        new_host,
        49_602,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let extra_old_a = build_v4_host_a_response(old_host, std::net::Ipv4Addr::new(127, 0, 0, 2), 120);

    // Part A: after old TXT expires (becoming empty), adding a second A record on `old_host`
    // triggers re-resolution of `PrinterTxt` with empty TXT, which MUST NOT revert port 49602 to 49601.
    let sender_a = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        let old_pkt = old_pkt.clone();
        let new_pkt = new_pkt.clone();
        let extra_old_a = extra_old_a.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&old_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&new_pkt);
            std::thread::sleep(Duration::from_millis(2350));
            transmit(&extra_old_a);
        }
    });

    let discovered_a = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(3600)))
        .expect("resolve_once_on_port after superseded TXT expiry + old host A update");
    sender_a.join().expect("join sender A");

    assert_eq!(discovered_a.len(), 1, "expected 1 service, got {discovered_a:?}");
    assert_eq!(discovered_a[0].fullname, lower_name);
    assert_eq!(
        discovered_a[0].port, 49_602,
        "expired TXT on superseded spelling must not revert active port 49602 to 49601"
    );

    // Part B: genuine port change (49603) on `PrinterTxt` after TXT expiry MUST still reactivate it.
    let new_port_upper = build_v4_mdns_response(
        &service_type,
        &upper_name,
        old_host,
        49_603,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let sender_b = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        let old_pkt = old_pkt.clone();
        let new_pkt = new_pkt.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&old_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&new_pkt);
            std::thread::sleep(Duration::from_millis(2350));
            transmit(&extra_old_a);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&new_port_upper);
        }
    });
    let discovered_b = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(3800)))
        .expect("resolve_once_on_port with genuine port change on previous spelling");
    sender_b.join().expect("join sender B");

    assert_eq!(discovered_b.len(), 1);
    assert_eq!(discovered_b[0].fullname, upper_name);
    assert_eq!(discovered_b[0].port, 49_603);

    // Part C: genuine non-empty TXT update (`version=2`) on `PrinterTxt` MUST also reactivate it.
    let updated_txt_upper = build_v4_mdns_response_custom_ttls(
        &service_type,
        &upper_name,
        old_host,
        49_601,
        std::net::Ipv4Addr::LOCALHOST,
        &[b"version=2"],
        120,
        120,
        120,
        120,
    );
    let sender_c = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&old_pkt);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&new_pkt);
        std::thread::sleep(Duration::from_millis(250));
        transmit(&updated_txt_upper);
    });
    let discovered_c = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port with genuine non-empty TXT update on previous spelling");
    sender_c.join().expect("join sender C");

    assert_eq!(discovered_c.len(), 1);
    assert_eq!(discovered_c[0].fullname, upper_name);
    assert_eq!(discovered_c[0].txt.get("version").map(String::as_str), Some("2"));
}

#[cfg(target_os = "linux")]
#[test]
fn shared_runtime_init_failure_returns_eio_without_panic() {
    let test_port = 5633;
    if std::env::var("NSH_MDNS_TEST_RUNTIME_INIT_CHILD").as_deref() == Ok("1") {
        // Privileged credentials (root or CAP_SYS_RESOURCE in the initial user namespace)
        // are exempt from Linux `RLIMIT_NPROC`. Probe thread creation first so we skip fault
        // injection cleanly instead of failing spuriously in privileged containers.
        if let Ok(probe_thread) = std::thread::Builder::new().spawn(|| {}) {
            let _ = probe_thread.join();
            println!("NSH_MDNS_RLIMIT_NPROC_EXEMPT");
            return;
        }

        let rt = new_current_thread_rt();
        let res =
            rt.block_on(resolve_once_on_port("_r8rt._tcp.local.", test_port, Duration::from_millis(200)));
        let err = res.expect_err("runtime init failure under thread limit must return EIO");
        assert_eq!(err.code(), "EIO");

        let bind_err = DaemonHandle::bind_port(test_port)
            .err()
            .expect("DaemonHandle::bind_port under thread limit must return EIO");
        assert_eq!(bind_err.code(), "EIO");

        assert!(
            !linux_udp_port_is_bound(test_port),
            "UDP port {test_port} must not be bound when runtime initialization fails"
        );
        println!("NSH_MDNS_FAULT_INJECTED_EIO");
        return;
    }

    let exe = std::env::current_exe().expect("current test executable");
    if let Ok(output) = std::process::Command::new("prlimit")
        .arg("--nproc=1")
        .arg("--")
        .arg(&exe)
        .arg("--exact")
        .arg("shared_runtime_init_failure_returns_eio_without_panic")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env("NSH_MDNS_TEST_RUNTIME_INIT_CHILD", "1")
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child process should exit 0 after returning EIO without panic (or skipping when exempt); status={:?}, stdout={stdout}, stderr={stderr}",
            output.status,
        );
        assert!(
            stdout.contains("NSH_MDNS_FAULT_INJECTED_EIO") || stdout.contains("NSH_MDNS_RLIMIT_NPROC_EXEMPT"),
            "unexpected child output: stdout={stdout}, stderr={stderr}"
        );
    }

    // Control: unrestricted parent resolves normally and idempotently in both privileged and
    // unprivileged environments.
    let rt = new_current_thread_rt();
    let empty_1 = rt
        .block_on(resolve_once_on_port(
            &test_service_type("r8ok"),
            test_port,
            Duration::from_millis(150),
        ))
        .expect("unrestricted resolve_once_on_port should succeed");
    assert!(empty_1.is_empty());
    let empty_2 = rt
        .block_on(resolve_once_on_port(
            &test_service_type("r8o2"),
            test_port,
            Duration::from_millis(150),
        ))
        .expect("second unrestricted resolve_once_on_port should succeed");
    assert!(empty_2.is_empty());
}

#[test]
fn resolve_once_unresolved_ptr_expiry_does_not_remove_resolved_spelling() {
    let service_type = test_service_type("uptr");
    let test_port = 5635;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);
    let rt = new_current_thread_rt();

    let upper_name = format!("PrinterPtr.{service_type}");
    let lower_name = format!("printerptr.{service_type}");

    let ptr_only_upper = build_ptr_only_response(&service_type, &upper_name, 2);
    let full_lower = build_v4_mdns_response(
        &service_type,
        &lower_name,
        "uptr-host.local.",
        49_970,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );

    // Part A: PTR-only `PrinterPtr` (TTL=2s, never resolved) arrives BEFORE full `printerptr` (TTL=120s).
    // Expiry of `PrinterPtr` at ~2.15s must NOT remove resolved `printerptr`.
    let sender_a = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        let ptr_only_upper = ptr_only_upper.clone();
        let full_lower = full_lower.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&ptr_only_upper);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&full_lower);
        }
    });

    let discovered_a = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(3500)))
        .expect("resolve_once_on_port with unresolved PTR expiring after resolved lowercase");
    sender_a.join().expect("join sender A");

    assert_eq!(
        discovered_a.len(),
        1,
        "unresolved PTR expiry for old spelling must not erase resolved spelling: {discovered_a:?}"
    );
    assert_eq!(discovered_a[0].fullname, lower_name);
    assert_eq!(discovered_a[0].port, 49_970);

    // Part B: full `printerptr` resolves FIRST, then PTR-only `PrinterPtr` (TTL=2s) arrives and expires.
    let sender_b = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&full_lower);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&ptr_only_upper);
    });

    let discovered_b = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(3500)))
        .expect("resolve_once_on_port with later unresolved PTR expiring");
    sender_b.join().expect("join sender B");

    assert_eq!(discovered_b.len(), 1);
    assert_eq!(discovered_b[0].fullname, lower_name);
    assert_eq!(discovered_b[0].port, 49_970);
}

#[test]
fn resolve_once_unresolved_spelling_multiple_expiries_do_not_remove_active() {
    let service_type = test_service_type("ume");
    let test_port = 5641;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);
    let rt = new_current_thread_rt();

    let lower_name = format!("printerume.{service_type}");
    let upper_name = format!("PrinterUme.{service_type}");

    let active_lower = build_v4_mdns_response(
        &service_type,
        &lower_name,
        "ume-active-host.local.",
        49_985,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    // Unresolved upper spelling has SRV (TTL=2s) + PTR (TTL=4s) pointing to a host with no A/AAAA,
    // causing TWO separate `ServiceRemoved` events for `PrinterUme` without ever resolving.
    let unresolved_upper =
        build_ptr_srv_no_addr_response(&service_type, &upper_name, "ume-missing-addr.local.", 49_986, 4, 2);

    let sender_a = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        let active_lower = active_lower.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&active_lower);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&unresolved_upper);
        }
    });

    let discovered_a = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(5200)))
        .expect("resolve across both SRV and PTR expiry of unresolved spelling");
    sender_a.join().expect("join sender A");

    assert_eq!(
        discovered_a.len(),
        1,
        "second expiry of unresolved spelling must not remove active resolved spelling: {discovered_a:?}"
    );
    assert_eq!(discovered_a[0].fullname, lower_name);
    assert_eq!(discovered_a[0].port, 49_985);

    // Control: if the previously unresolved spelling subsequently receives its host A record,
    // it resolves normally and becomes active.
    let late_upper =
        build_ptr_srv_no_addr_response(&service_type, &upper_name, "ume-late-addr.local.", 49_986, 120, 120);
    let late_a = build_v4_host_a_response("ume-late-addr.local.", std::net::Ipv4Addr::LOCALHOST, 120);

    let sender_b = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&active_lower);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&late_upper);
        std::thread::sleep(Duration::from_millis(300));
        transmit(&late_a);
    });

    let discovered_b = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1600)))
        .expect("resolve when unresolved spelling later gains host address");
    sender_b.join().expect("join sender B");

    assert_eq!(discovered_b.len(), 1);
    assert_eq!(discovered_b[0].fullname, upper_name);
    assert_eq!(discovered_b[0].port, 49_986);
}

#[cfg(target_os = "linux")]
#[test]
fn single_family_bind_fails_with_eio_when_authorized_socket_unavailable() {
    let service_type = test_service_type("sfb");
    let test_port = 5651;

    // Exclusively bind `[::1]:test_port` without SO_REUSEPORT so `mdns-sd`'s IPv6 wildcard
    // `[::]:test_port` bind fails while its IPv4 wildcard `0.0.0.0:test_port` bind still succeeds.
    let Ok(blocker_v6) = std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, test_port)) else {
        // Host has no IPv6 stack available; verify IPv4-only still binds cleanly.
        let v4 = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV4_ONLY)
            .expect("IPv4-only bind should succeed");
        v4.close();
        return;
    };

    let bind_err = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV6_ONLY)
        .err()
        .expect("IPv6-only bind must fail with EIO when IPv6 socket is unavailable");
    assert_eq!(bind_err.code(), "EIO");

    let rt = new_current_thread_rt();
    let resolve_err = rt
        .block_on(resolve_once_on_port_with_families(
            &service_type,
            test_port,
            MdnsAddressFamilies::IPV6_ONLY,
            Duration::from_millis(300),
        ))
        .expect_err("IPv6-only resolve_once must return EIO when IPv6 socket cannot bind");
    assert_eq!(resolve_err.code(), "EIO");

    // IPv4-only daemon on the same port still binds cleanly while IPv6 is blocked.
    let v4_ok = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV4_ONLY)
        .expect("IPv4-only bind should still succeed while IPv6 is occupied");
    v4_ok.close();

    // Release the exclusive IPv6 socket and verify IPv6-only bind now succeeds.
    drop(blocker_v6);
    let v6_ok = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV6_ONLY)
        .expect("IPv6-only bind should succeed once port is released");
    v6_ok.close();
}

#[test]
fn resolve_once_txt_key_case_only_refresh_does_not_revive_old_endpoint() {
    let service_type = test_service_type("tkc");
    let test_port = 5653;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);
    let rt = new_current_thread_rt();

    let upper_name = format!("PrinterTkc.{service_type}");
    let lower_name = format!("printertkc.{service_type}");

    let old_pkt = build_v4_mdns_response_custom_ttls(
        &service_type,
        &upper_name,
        "tkc-host-a.local.",
        49_621,
        std::net::Ipv4Addr::LOCALHOST,
        &[b"KEY=v"],
        120,
        120,
        120,
        120,
    );
    let new_pkt = build_v4_mdns_response(
        &service_type,
        &lower_name,
        "tkc-host-b.local.",
        49_622,
        std::net::Ipv4Addr::LOCALHOST,
        120,
    );
    let txt_case_only = build_txt_only_response(&upper_name, &[b"key=v"], 120);
    let txt_value_change = build_txt_only_response(&upper_name, &[b"key=w"], 120);

    // Part A: `KEY=v -> key=v` on superseded `PrinterTkc` is RFC 6763 equivalent and must NOT
    // revert active `printertkc` (49622) back to `PrinterTkc` (49621).
    let sender_a = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        let old_pkt = old_pkt.clone();
        let new_pkt = new_pkt.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            let transmit = |pkt: &[u8]| {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(pkt, dest);
                    }
                }
            };
            std::thread::sleep(Duration::from_millis(150));
            transmit(&old_pkt);
            std::thread::sleep(Duration::from_millis(200));
            transmit(&new_pkt);
            std::thread::sleep(Duration::from_millis(250));
            transmit(&txt_case_only);
        }
    });

    let discovered_a = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port with TXT key case-only refresh");
    sender_a.join().expect("join sender A");

    assert_eq!(discovered_a.len(), 1);
    assert_eq!(discovered_a[0].fullname, lower_name);
    assert_eq!(
        discovered_a[0].port, 49_622,
        "TXT key case-only refresh `KEY=v -> key=v` must not revive superseded port 49621"
    );

    // Part B: `KEY=v -> key=w` is a real TXT value change and MUST reactivate `PrinterTkc` (49621),
    // preserving the returned key spelling `key`.
    let sender_b = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let transmit = |pkt: &[u8]| {
            for v4_addr in &joined_v4_addrs {
                if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                    let _ = sock.set_multicast_loop_v4(true);
                    let _ = sock.send_to(pkt, dest);
                }
            }
        };
        std::thread::sleep(Duration::from_millis(150));
        transmit(&old_pkt);
        std::thread::sleep(Duration::from_millis(200));
        transmit(&new_pkt);
        std::thread::sleep(Duration::from_millis(250));
        transmit(&txt_value_change);
    });

    let discovered_b = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port with real TXT value update");
    sender_b.join().expect("join sender B");

    assert_eq!(discovered_b.len(), 1);
    assert_eq!(discovered_b[0].fullname, upper_name);
    assert_eq!(discovered_b[0].port, 49_621);
    assert_eq!(discovered_b[0].txt.get("key").map(String::as_str), Some("w"));
}
