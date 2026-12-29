//! Integration and E2E tests for `nsh-mdns`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use mdns_sd::{DaemonStatus, ServiceDaemon, ServiceEvent, ServiceInfo, TxtProperty};
use nsh_core::access::{Access, Capabilities, SocketGrant, TrustedPaths};
use nsh_core::element::{Quotas, System, declarations};
use nsh_core::prelude::*;
use nsh_engine::EngineConfig;
use nsh_mdns::service::collect_resolved_events;
use nsh_mdns::types::validate_txt_packet_size;
use nsh_mdns::{
    DaemonHandle, GuardedMdnsEvent, MDNS_PORT, Mdns, MdnsAddressFamilies, MdnsAdvertiser, MdnsBrowser,
    MdnsError, MdnsEvent, MdnsEventKind, MdnsRegisterConfig, authorize_mdns, registry, resolve_once_on_port,
    resolve_once_on_port_with_families, validate_instance_name, validate_service_type, validate_txt_records,
};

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
fn system_capabilities_and_refuse_connections_are_enforced() {
    let unrestricted = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    assert!(authorize_mdns(&unrestricted, MDNS_PORT).is_ok());

    let refused = unrestricted.with_refuse_connections(Some(Arc::new(|target| {
        JsError::Error(format!("blocked {target}")).with_code("ECONNREFUSED")
    })));
    let refused_err = MdnsBrowser::new(refused.clone()).err().unwrap();
    assert_eq!(refused_err.code(), Some("ECONNREFUSED"));
    let adv_err = MdnsAdvertiser::new(refused).err().unwrap();
    assert_eq!(adv_err.code(), Some("ECONNREFUSED"));

    let denied_access = Access {
        declared: Capabilities::default(),
        granted: None,
    };
    let denied_sys = System::new(Arc::new(denied_access), None, TrustedPaths::default(), Quotas::default());
    let err = MdnsBrowser::new(denied_sys).err().unwrap();
    assert_eq!(err.code(), Some(nsh_core::element::codes::ACCESS_DENIED));

    let mut granted_caps = Capabilities::default();
    granted_caps
        .network
        .sockets
        .push(SocketGrant::new("224.0.0.251:5353").unwrap());
    let granted_sys = System::new(
        Arc::new(Access {
            declared: granted_caps,
            granted: None,
        }),
        None,
        TrustedPaths::default(),
        Quotas::default(),
    );
    assert!(authorize_mdns(&granted_sys, MDNS_PORT).is_ok());
    let mut browser = MdnsBrowser::new(granted_sys).unwrap();
    browser.close();
}

#[test]
fn typescript_declarations_include_mdns_exports() {
    let dts = declarations(&registry(), &[]);
    assert!(dts.contains("MdnsBrowser"), "{dts}");
    assert!(dts.contains("MdnsAdvertiser"), "{dts}");
    assert!(dts.contains("export declare const Mdns: MdnsModule;"), "{dts}");
    assert!(dts.contains("resolveOnce"), "{dts}");
    assert!(dts.contains("MdnsServiceInfo"), "{dts}");
    assert!(dts.contains("txtRaw"), "{dts}");
    assert!(dts.contains("MdnsEvent"), "{dts}");
    assert!(dts.contains("(value: MdnsEvent) => void"), "{dts}");
    assert!(!dts.contains("GuardedMdnsEvent"), "{dts}");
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
fn stale_stop_does_not_terminate_newer_browse() {
    let service_type = test_service_type("stl");
    let test_port = 5545;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx_a, stop_a) = browser.browse_stream(&service_type).expect("start browse A");
    rt.block_on(async {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .expect("timeout waiting for SearchStarted A")
            .expect("channel A open");
        assert_eq!(ev.kind, MdnsEventKind::SearchStarted);
        assert_eq!(ev.service_type, service_type);
    });

    browser.stop_browse(service_type.clone()).expect("stop_browse A");

    let (mut rx_b, stop_b) = browser.browse_stream(&service_type).expect("start browse B");
    rt.block_on(async {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for SearchStarted B")
            .expect("channel B open");
        assert_eq!(ev.kind, MdnsEventKind::SearchStarted);
        assert_eq!(ev.service_type, service_type);
    });

    // Invoking the stale Stop handle from browse A must not affect browse B.
    drop(stop_a);

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "after-stale-stop".to_owned(),
            port: 49_201,
            host_name: Some("stale-stop-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register service after stale stop");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut resolved = None;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(250), rx_b.recv()).await {
                Ok(Some(ev)) if ev.kind == MdnsEventKind::Resolved => {
                    if let Some(svc) = ev.service
                        && svc.fullname == registered.fullname
                    {
                        resolved = Some(svc);
                        break;
                    }
                },
                Ok(None) => panic!("browse B was prematurely terminated by stale stop A"),
                _ => {},
            }
        }
        let svc = resolved.expect("browse B should still resolve newly registered instance");
        assert_eq!(svc.port, 49_201);
    });

    drop(stop_b);
    rt.block_on(async {
        let closed =
            tokio::time::timeout(Duration::from_secs(2), async { while rx_b.recv().await.is_some() {} })
                .await;
        assert!(closed.is_ok(), "browse B stream should close after stop B");
    });

    browser.close();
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
fn duplicate_active_browse_is_rejected_without_disrupting_existing_subscription() {
    let service_type = test_service_type("dup");
    let test_port = 5549;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx_a, stop_a) = browser.browse_stream(&service_type).expect("first browse");
    let equivalent_type = service_type.trim_end_matches('.').to_ascii_uppercase();

    let dup_err = browser
        .browse_stream(&equivalent_type)
        .expect_err("duplicate active browse should be rejected");
    assert_eq!(dup_err.code(), "EINVAL");

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "dup-survivor".to_owned(),
            port: 49_203,
            host_name: Some("dup-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register service");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut resolved = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx_a.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == registered.fullname)
            {
                resolved = true;
                break;
            }
        }
        assert!(resolved, "original browse subscription should continue receiving events");
    });

    drop(stop_a);
    let (_rx_b, stop_b) = browser
        .browse_stream(&equivalent_type)
        .expect("browse should succeed again after previous stop");
    drop(stop_b);

    browser.close();
    advertiser.close();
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
fn search_started_event_reports_exact_normalized_service_type() {
    let service_type = test_service_type("str");
    let raw_without_dot = service_type.trim_end_matches('.').to_owned();
    let test_port = 5553;
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, _stop) = browser.browse_stream(&raw_without_dot).expect("browse");
    let started_type = rt.block_on(async {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timeout waiting for SearchStarted")
            .expect("stream open");
        assert_eq!(ev.kind, MdnsEventKind::SearchStarted);
        assert_eq!(ev.service_type, service_type);
        assert!(
            !ev.service_type.contains(" on "),
            "SearchStarted service_type must not contain interface description: {}",
            ev.service_type
        );
        ev.service_type
    });

    browser
        .stop_browse(started_type)
        .expect("stop_browse should accept SearchStarted.service_type directly");
    rt.block_on(async {
        let closed =
            tokio::time::timeout(Duration::from_secs(2), async { while rx.recv().await.is_some() {} }).await;
        assert!(closed.is_ok(), "browse stream should close after stop_browse");
    });

    browser.close();
}

#[test]
fn auto_address_register_returns_non_empty_address_snapshot_and_preserves_link_local_scope() {
    let service_type = test_service_type("aut");
    let test_port = 5555;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "auto-addr-node".to_owned(),
            port: 49_204,
            host_name: Some("auto-addr-host.local.".to_owned()),
            addresses: None,
            txt: None,
        })
        .expect("register with auto addresses");

    assert!(
        !registered.addresses.is_empty(),
        "auto-address registration should return a non-empty snapshot of enabled interface addresses"
    );

    let resolved_via_browse = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == registered.fullname
            {
                return svc;
            }
        }
        panic!("expected browse to resolve auto-addressed service {}", registered.fullname);
    });

    let resolved_via_once = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port")
        .into_iter()
        .find(|svc| svc.fullname == registered.fullname)
        .expect("expected resolve_once_on_port to resolve auto-addressed service");

    for resolved in [&resolved_via_browse, &resolved_via_once] {
        assert!(
            resolved
                .addresses
                .iter()
                .any(|addr| registered.addresses.contains(addr)),
            "expected registered snapshot {:?} to overlap resolved addresses {:?}",
            registered.addresses,
            resolved.addresses
        );

        for addr in &resolved.addresses {
            if addr.to_ascii_lowercase().starts_with("fe80:") {
                assert!(
                    addr.contains('%'),
                    "IPv6 link-local address must preserve interface scope: {addr}"
                );
            }
        }
    }

    // If the host daemon has joined IPv6 link-local interfaces, verify link-local scope is observed.
    let probe_daemon = ServiceDaemon::new_with_port(5556).expect("probe daemon");
    let has_joined_link_local = probe_daemon
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .is_some_and(|status| match status {
            DaemonStatus::Running(state) => state.enabled_intfs().iter().any(|intf| {
                intf.ipv6().is_some_and(|v6| {
                    v6.is_joined()
                        && v6.addrs().iter().any(|ip| match ip {
                            std::net::IpAddr::V6(addr) => (addr.segments()[0] & 0xffc0) == 0xfe80,
                            std::net::IpAddr::V4(_) => false,
                        })
                })
            }),
            _ => false,
        });
    let _ = probe_daemon.shutdown();

    if has_joined_link_local {
        assert!(
            registered
                .addresses
                .iter()
                .any(|addr| addr.to_ascii_lowercase().starts_with("fe80:") && addr.contains('%')),
            "expected scoped IPv6 link-local address in registered snapshot: {:?}",
            registered.addresses
        );
    }

    drop(stop);
    browser.close();
    advertiser.close();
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

fn build_link_local_mdns_response(
    service_type: &str,
    fullname: &str,
    host_name: &str,
    port: u16,
    link_local_addr: std::net::Ipv6Addr,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    // DNS header: ID=0, QR|AA=0x8400, QD=0, AN=4, NS=0, AR=0
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, fullname);
    push_dns_rr(&mut pkt, service_type, 12, 0x0001, 120, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, fullname, 33, 0x8001, 120, &srv_rdata);

    push_dns_rr(&mut pkt, fullname, 16, 0x8001, 120, &[0x00]);
    push_dns_rr(&mut pkt, host_name, 28, 0x8001, 120, &link_local_addr.octets());
    pkt
}

#[test]
fn ipv6_link_local_address_preserves_interface_scope() {
    let service_type = test_service_type("ll6");
    let fullname = format!("ll6-node.{service_type}");
    let host_name = "ll6-host.local.";
    let test_port = 5569;
    let link_local_ip = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x1234, 0x5678);
    let link_local_str = link_local_ip.to_string();

    // Determine which joined IPv4 interfaces the mDNS daemon uses so we send real multicast packets on each.
    let probe = ServiceDaemon::new_with_port(test_port).expect("start probe daemon");
    let joined_v4_intfs: Vec<(std::net::Ipv4Addr, String)> = probe
        .status()
        .ok()
        .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
        .map(|status| match status {
            DaemonStatus::Running(state) => state
                .enabled_intfs()
                .iter()
                .filter(|intf| intf.index() != 0)
                .filter_map(|intf| {
                    let v4 = intf.ipv4().filter(|m| m.is_joined())?;
                    let first_v4 = v4.addrs().iter().find_map(|ip| match ip {
                        std::net::IpAddr::V4(addr) => Some(*addr),
                        std::net::IpAddr::V6(_) => None,
                    })?;
                    #[cfg(windows)]
                    let scope = intf.index().to_string();
                    #[cfg(not(windows))]
                    let scope = intf.name().to_owned();
                    Some((first_v4, scope))
                })
                .collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default();
    if let Ok(rx) = probe.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    assert!(
        !joined_v4_intfs.is_empty(),
        "expected at least one joined IPv4 multicast interface"
    );

    let packet = build_link_local_mdns_response(&service_type, &fullname, host_name, 49_212, link_local_ip);
    let stop_responder = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let responder_stop = Arc::clone(&stop_responder);
    let responder_intfs = joined_v4_intfs.clone();
    let responder_thread = std::thread::spawn(move || {
        let sockets: Vec<std::net::UdpSocket> = responder_intfs
            .iter()
            .filter_map(|(v4_addr, _)| {
                let sock = std::net::UdpSocket::bind((*v4_addr, 0)).ok()?;
                let _ = sock.set_multicast_loop_v4(true);
                Some(sock)
            })
            .collect();
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        while !responder_stop.load(std::sync::atomic::Ordering::Acquire) {
            for sock in &sockets {
                let _ = sock.send_to(&packet, dest);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    });

    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();
    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let via_browse = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == fullname
            {
                return svc;
            }
        }
        panic!("expected browse to resolve IPv6 link-local service {fullname}");
    });

    let via_once = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port")
        .into_iter()
        .find(|svc| svc.fullname == fullname)
        .expect("expected resolve_once_on_port to resolve IPv6 link-local service");

    stop_responder.store(true, std::sync::atomic::Ordering::Release);
    responder_thread.join().expect("join responder thread");

    let expected_scoped: Vec<String> = joined_v4_intfs
        .iter()
        .map(|(_, scope)| format!("{link_local_str}%{scope}"))
        .collect();
    for resolved in [&via_browse, &via_once] {
        assert!(
            resolved
                .addresses
                .iter()
                .any(|addr| expected_scoped.contains(addr)),
            "expected scoped IPv6 link-local address from {expected_scoped:?}, got {:?}",
            resolved.addresses
        );
        assert!(
            !resolved.addresses.iter().any(|addr| addr == &link_local_str),
            "IPv6 link-local address must not lose its interface scope: {:?}",
            resolved.addresses
        );
    }

    drop(stop);
    browser.close();
}

#[test]
fn mixed_case_service_types_normalize_and_interoperate() {
    let service_type = test_service_type("cas");
    let upper_no_dot = service_type.trim_end_matches('.').to_ascii_uppercase();
    let mixed_stop = service_type.replace("._tcp.local.", "._Tcp.Local.");
    let test_port = 5559;

    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, _stop) = browser
        .browse_stream(&upper_no_dot)
        .expect("browse with uppercase service type");

    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "MixedCaseInstance".to_owned(),
            port: 49_205,
            host_name: Some("case-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register lowercase service type");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == registered.fullname
            {
                assert_eq!(svc.service_type, service_type);
                assert_eq!(svc.instance_name, "MixedCaseInstance");
                return;
            }
        }
        panic!("expected uppercase browse to resolve lowercase registered service");
    });

    browser
        .stop_browse(mixed_stop)
        .expect("stop_browse with mixed-case service type");
    rt.block_on(async {
        let closed =
            tokio::time::timeout(Duration::from_secs(2), async { while rx.recv().await.is_some() {} }).await;
        assert!(closed.is_ok(), "browse stream should close after mixed-case stop_browse");
    });

    browser.close();
    advertiser.close();
}

#[test]
fn consecutive_hyphens_in_service_type_rejected_with_einval() {
    let invalid_type = "_foo--bar._tcp.local.";
    let valid_type = test_service_type("a-b");
    let test_port = 5561;

    assert!(matches!(validate_service_type(invalid_type), Err(MdnsError::InvalidInput(_))));
    assert_eq!(validate_service_type(invalid_type).unwrap_err().code(), "EINVAL");

    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let reg_err = advertiser
        .register(&MdnsRegisterConfig {
            service_type: invalid_type.to_owned(),
            instance_name: "bad-service".to_owned(),
            port: 49_206,
            host_name: Some("hyphen-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .unwrap_err();
    assert_eq!(reg_err.code(), "EINVAL");

    let browse_err = advertiser.browse(invalid_type).unwrap_err();
    assert_eq!(browse_err.code(), "EINVAL");

    let stream_err = browser.browse_stream(invalid_type).unwrap_err();
    assert_eq!(stream_err.code(), "EINVAL");

    let resolve_err = rt
        .block_on(resolve_once_on_port(invalid_type, test_port, Duration::from_millis(300)))
        .unwrap_err();
    assert_eq!(resolve_err.code(), "EINVAL");

    // Single interior hyphen remains valid end-to-end.
    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: valid_type.clone(),
            instance_name: "single-hyphen".to_owned(),
            port: 49_207,
            host_name: Some("hyphen-ok.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("single-hyphen service type should register");
    let discovered = rt
        .block_on(resolve_once_on_port(&valid_type, test_port, Duration::from_millis(1500)))
        .expect("resolve single-hyphen service");
    assert!(discovered.iter().any(|svc| svc.fullname == registered.fullname));

    browser.close();
    advertiser.close();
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
fn raw_and_valueless_txt_properties_are_preserved() {
    let service_type = test_service_type("raw");
    let test_port = 5565;

    let raw_daemon = ServiceDaemon::new_with_port(test_port).expect("start raw mdns-sd daemon");
    let props = vec![
        TxtProperty::from("flag"),
        TxtProperty::from(("empty", b"".as_slice())),
        TxtProperty::from(("bin", [0xffu8, 0x00, 0xfe].as_slice())),
        TxtProperty::from(("utf8", b"ok".as_slice())),
    ];
    let raw_info =
        ServiceInfo::new(&service_type, "raw-txt-node", "raw-txt-host.local.", "127.0.0.1", 49_210, props)
            .expect("construct raw ServiceInfo");
    let expected_fullname = raw_info.get_fullname().to_owned();
    raw_daemon.register(raw_info).expect("register raw ServiceInfo");

    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();
    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let via_browse = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == expected_fullname
            {
                return svc;
            }
        }
        panic!("expected browse to resolve raw TXT service {expected_fullname}");
    });

    let via_once = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port")
        .into_iter()
        .find(|svc| svc.fullname == expected_fullname)
        .expect("expected resolve_once_on_port to resolve raw TXT service");

    for svc in [&via_browse, &via_once] {
        assert_eq!(svc.txt_raw.get("flag"), Some(&None), "valueless boolean TXT key must stay None");
        assert_eq!(
            svc.txt_raw.get("empty"),
            Some(&Some(Vec::new())),
            "empty TXT value must stay Some([])"
        );
        assert_eq!(
            svc.txt_raw.get("bin"),
            Some(&Some(vec![0xff, 0x00, 0xfe])),
            "binary TXT value must preserve exact bytes"
        );
        assert_eq!(svc.txt_raw.get("utf8"), Some(&Some(b"ok".to_vec())));
        assert_eq!(svc.txt.get("utf8").map(String::as_str), Some("ok"));
    }

    drop(stop);
    browser.close();
    if let Ok(rx) = raw_daemon.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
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

#[component]
fn MdnsDiscoveryApp() -> impl IntoElement {
    let status = signal(String::from("mDNS: searching"));
    let service_type = test_service_type("ui");

    spawn({
        let service_type = service_type.clone();
        async move {
            let discovered = resolve_once_on_port(&service_type, 5543, Duration::from_millis(1500))
                .await
                .unwrap_or_default();
            if let Some(svc) = discovered.first() {
                status.set(format!("mDNS: found {} on {}", svc.instance_name, svc.port));
            } else {
                status.set("mDNS: none".to_owned());
            }
        }
    });

    view().child(text(move || status.get()))
}

#[test]
fn headless_ui_displays_real_mdns_resolution() {
    let service_type = test_service_type("ui");
    let advertiser = DaemonHandle::bind_port(5543).expect("bind advertiser");
    let mut txt = HashMap::new();
    txt.insert("ui".to_owned(), "ready".to_owned());
    advertiser
        .register(&MdnsRegisterConfig {
            service_type,
            instance_name: "desk-node".to_owned(),
            port: 47_777,
            host_name: Some("desk-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt),
        })
        .expect("register service");

    let mut app =
        nsh_testing::Headless::start(EngineConfig::new(nsh_testing::windowed_root::<MdnsDiscoveryApp>()))
            .expect("start headless NSH engine");
    app.wait_for("mDNS: found desk-node on 47777")
        .expect("headless UI should render resolved mDNS service");

    advertiser.close();
}

#[test]
fn concurrent_stop_and_rebrowse_never_kills_new_subscription() {
    let service_type = test_service_type("crb");
    let test_port = 5571;
    let advertiser = Arc::new(DaemonHandle::bind_port(test_port).expect("bind advertiser"));
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");

    for iter in 0..8 {
        let (_rx_a, stop_a) = browser.browse_stream(&service_type).expect("start browse A");
        let start_barrier = Arc::new(Barrier::new(2));
        let done_barrier = Arc::new(Barrier::new(2));
        let worker_start = Arc::clone(&start_barrier);
        let worker_done = Arc::clone(&done_barrier);
        let worker_service_type = service_type.clone();
        let worker_advertiser = Arc::clone(&advertiser);

        let worker = std::thread::spawn(move || {
            let mut browser = browser;
            let rt = new_current_thread_rt();
            worker_start.wait();
            let attempt = browser.browse_stream(&worker_service_type);
            // Wait until the main thread has definitely finished dropping stop_a.
            worker_done.wait();

            let (mut rx_b, stop_b) = match attempt {
                Ok(pair) => pair,
                Err(err) => {
                    assert_eq!(err.code(), "EINVAL");
                    browser
                        .browse_stream(&worker_service_type)
                        .expect("rebrowse must succeed once stop_a finished")
                },
            };

            let registered = worker_advertiser
                .register(&MdnsRegisterConfig {
                    service_type: worker_service_type.clone(),
                    instance_name: format!("race-inst-{iter}"),
                    port: 49_300 + iter,
                    host_name: Some(format!("race-host-{iter}.local.")),
                    addresses: Some(vec!["127.0.0.1".to_owned()]),
                    txt: None,
                })
                .expect("register service for race iteration");

            rt.block_on(async {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let mut resolved = false;
                while tokio::time::Instant::now() < deadline {
                    match tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await {
                        Ok(Some(ev)) if ev.kind == MdnsEventKind::Resolved => {
                            if ev
                                .service
                                .as_ref()
                                .is_some_and(|svc| svc.fullname == registered.fullname)
                            {
                                resolved = true;
                                break;
                            }
                        },
                        Ok(None) => {
                            panic!("iteration {iter}: concurrent browse B was killed by stale stop A")
                        },
                        _ => {},
                    }
                }
                assert!(
                    resolved,
                    "iteration {iter}: expected browse B to resolve {}",
                    registered.fullname
                );
            });

            drop(stop_b);
            let _ = worker_advertiser.unregister(&registered.fullname);
            browser
        });

        start_barrier.wait();
        drop(stop_a);
        done_barrier.wait();

        browser = worker.join().expect("join rebrowse thread");
    }

    browser.close();
    advertiser.close();
}

#[test]
fn unregistering_one_service_preserves_sibling_sharing_host() {
    let service_type = test_service_type("sib");
    let test_port = 5573;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let reg_a = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sib-a".to_owned(),
            port: 49_401,
            host_name: Some("shared-sib.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register sibling A");

    let reg_b = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sib-b".to_owned(),
            port: 49_402,
            host_name: Some("shared-sib.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register sibling B");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw_a = false;
        let mut saw_b = false;
        while tokio::time::Instant::now() < deadline && !(saw_a && saw_b) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_a.fullname {
                    saw_a = true;
                } else if svc.fullname == reg_b.fullname {
                    saw_b = true;
                }
            }
        }
        assert!(saw_a && saw_b, "expected both siblings resolved (a={saw_a}, b={saw_b})");
    });

    // Wait past initial announcements before unregistering A.
    std::thread::sleep(Duration::from_millis(1400));
    advertiser
        .unregister(&reg_a.fullname)
        .expect("unregister sibling A");

    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2500);
        let mut saw_a_removed = false;
        let mut saw_b_removed = false;
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
            {
                if ev.fullname.as_deref() == Some(reg_a.fullname.as_str()) {
                    saw_a_removed = true;
                } else if ev.fullname.as_deref() == Some(reg_b.fullname.as_str()) {
                    saw_b_removed = true;
                }
            }
        }
        assert!(saw_a_removed, "expected sibling A to emit Removed");
        assert!(
            !saw_b_removed,
            "sibling B sharing host_name must not receive spurious Removed after A unregisters"
        );
    });

    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve remaining sibling B");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == reg_b.fullname && svc.addresses.iter().any(|a| a == "127.0.0.1")),
        "expected sibling B to remain resolvable with 127.0.0.1: {discovered:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
}

#[test]
fn guarded_callback_event_aborts_delivery_once_subscription_stopped() {
    let stopped = Arc::new(AtomicBool::new(false));
    let sample_event = MdnsEvent {
        kind: MdnsEventKind::Resolved,
        service_type: "_http._tcp.local.".to_owned(),
        fullname: Some("node._http._tcp.local.".to_owned()),
        service: None,
    };

    let active_guard = GuardedMdnsEvent::new(sample_event.clone(), Arc::clone(&stopped));
    assert_eq!(active_guard.try_take_event().unwrap(), sample_event);

    // Simulates a subsequent queued callback in the same JS batch after an earlier handler called stop().
    stopped.store(true, Ordering::Release);
    let cancelled_guard = GuardedMdnsEvent::new(sample_event, Arc::clone(&stopped));
    assert!(cancelled_guard.try_take_event().is_err());

    // End-to-end check: stopping immediately on Found prevents Resolved delivery and allows re-browse.
    let service_type = test_service_type("grd");
    let test_port = 5575;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx_a, stop_a) = browser.browse_stream(&service_type).expect("browse A");
    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "guard-node".to_owned(),
            port: 49_410,
            host_name: Some("guard-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register guard service");

    let mut stop_slot = Some(stop_a);
    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx_a.recv()).await
                && ev.kind == MdnsEventKind::Found
            {
                drop(stop_slot.take());
                break;
            }
        }
        assert!(stop_slot.is_none(), "expected Found event to trigger stop");
    });

    let (mut rx_b, stop_b) = browser.browse_stream(&service_type).expect("browse B after stop");
    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut resolved = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == registered.fullname)
            {
                resolved = true;
                break;
            }
        }
        assert!(resolved, "new subscription B should resolve cleanly");
    });

    drop(stop_b);
    browser.close();
    advertiser.close();
}

#[test]
fn dropping_browse_receiver_cleans_up_subscription_for_rebrowse() {
    let service_type = test_service_type("drp");
    let test_port = 5577;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx_a, stop_a) = browser.browse_stream(&service_type).expect("browse A");
    rt.block_on(async {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .expect("SearchStarted A timeout")
            .expect("stream A open");
        assert_eq!(ev.kind, MdnsEventKind::SearchStarted);
    });

    // Drop downstream receiver while keeping the old Stop handle alive.
    drop(rx_a);

    // Wait for forwarder exit cleanup to remove the dead subscription automatically.
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut rx_b, stop_b) = loop {
        match browser.browse_stream(&service_type) {
            Ok(pair) => break pair,
            Err(err) if err.code() == "EINVAL" && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            },
            Err(err) => panic!("expected automatic cleanup after receiver drop, got: {err}"),
        }
    };

    let reg1 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "after-rx-drop".to_owned(),
            port: 49_420,
            host_name: Some("drop-host-1.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register service 1");

    rt.block_on(async {
        let dl = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw = false;
        while tokio::time::Instant::now() < dl {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == reg1.fullname)
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "re-browsed stream B should resolve service 1");
    });

    // Dropping the stale stop_a must not disrupt active browse B.
    drop(stop_a);

    let reg2 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "after-stale-drop".to_owned(),
            port: 49_421,
            host_name: Some("drop-host-2.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register service 2");

    rt.block_on(async {
        let dl = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw = false;
        while tokio::time::Instant::now() < dl {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == reg2.fullname)
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "stream B should still resolve service 2 after dropping stale stop_a");
    });

    drop(stop_b);
    browser.close();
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
fn invalid_hostname_labels_rejected_with_einval_and_63_byte_label_succeeds() {
    let service_type = test_service_type("hln");
    let test_port = 5583;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());

    let label_64 = format!("{}.local.", "a".repeat(64));
    let too_long_total = format!(
        "{}.{}.{}.{}.{}.local.",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60),
        "e".repeat(20)
    );
    let empty_interior = "foo..bar.local.".to_owned();

    for bad_host in [&label_64, &too_long_total, &empty_interior] {
        let cfg = MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "bad-host-node".to_owned(),
            port: 49_440,
            host_name: Some(bad_host.clone()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        };
        assert_eq!(
            advertiser.register(&cfg).unwrap_err().code(),
            "EINVAL",
            "DaemonHandle::register should return EINVAL for `{bad_host}`"
        );
        assert_eq!(
            Mdns::register(cfg, sys.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "Mdns::register should return EINVAL for `{bad_host}`"
        );
    }

    let label_63 = format!("{}.local.", "b".repeat(63));
    let registered = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-63-host".to_owned(),
            port: 49_441,
            host_name: Some(label_63.clone()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("63-byte hostname label should register");
    assert_eq!(registered.hostname, label_63);

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve 63-byte hostname service");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == registered.fullname && svc.hostname.eq_ignore_ascii_case(&label_63)),
        "expected resolved service with 63-byte hostname label: {discovered:?}"
    );

    sys.locals.close_all();
    advertiser.close();
}

#[test]
fn port_zero_rejected_with_einval_across_all_entrypoints() {
    assert_eq!(DaemonHandle::bind_port(0).err().unwrap().code(), "EINVAL");
    assert_eq!(MdnsBrowser::bind_port(0).err().unwrap().code(), "EINVAL");

    let rt = new_current_thread_rt();
    let resolve_err = rt
        .block_on(resolve_once_on_port("_http._tcp.local.", 0, Duration::from_millis(100)))
        .unwrap_err();
    assert_eq!(resolve_err.code(), "EINVAL");
}

#[test]
fn mdns_register_invalid_first_call_does_not_leak_vm_daemon() {
    let service_type = test_service_type("vmr");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());

    assert!(!Mdns::has_local_advertiser(&sys));

    // Invalid first call must fail with EINVAL and must NOT persist a VM-scoped daemon.
    let bad_first = Mdns::register(
        MdnsRegisterConfig {
            service_type: "_bad--type._tcp.local.".to_owned(),
            instance_name: "bad-first".to_owned(),
            port: 49_450,
            host_name: None,
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .unwrap_err();
    assert_eq!(bad_first.code(), Some("EINVAL"));
    assert!(
        !Mdns::has_local_advertiser(&sys),
        "failed first Mdns::register must not leak a VM-scoped advertiser daemon"
    );

    // Valid call creates and stores the VM-scoped advertiser daemon.
    let registered = Mdns::register(
        MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "vm-good-node".to_owned(),
            port: 49_451,
            host_name: Some("vm-good-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("valid Mdns::register should succeed");
    assert!(Mdns::has_local_advertiser(&sys));

    // A later invalid call must fail with EINVAL while keeping the existing VM daemon alive.
    let bad_second = Mdns::register(
        MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "vm-bad-second".to_owned(),
            port: 0,
            host_name: None,
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .unwrap_err();
    assert_eq!(bad_second.code(), Some("EINVAL"));
    assert!(Mdns::has_local_advertiser(&sys));

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, MDNS_PORT, Duration::from_millis(1500)))
        .expect("resolve VM-registered service after later invalid call");
    assert!(
        discovered.iter().any(|svc| svc.fullname == registered.fullname),
        "existing VM-registered service should remain discoverable: {discovered:?}"
    );

    sys.locals.close_all();
    assert!(!Mdns::has_local_advertiser(&sys));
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
fn js_async_listener_does_not_deadlock_and_stop_in_found_suppresses_resolved() {
    let async_type = test_service_type("jsa");
    let stop_type = test_service_type("jss");
    let advertiser = DaemonHandle::bind_port(MDNS_PORT).expect("bind advertiser on MDNS_PORT");

    let reg_async = advertiser
        .register(&MdnsRegisterConfig {
            service_type: async_type.clone(),
            instance_name: "js-async-node".to_owned(),
            port: 49_520,
            host_name: Some("js-async-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register async JS test service");

    let reg_stop = advertiser
        .register(&MdnsRegisterConfig {
            service_type: stop_type.clone(),
            instance_name: "js-stop-node".to_owned(),
            port: 49_521,
            host_name: Some("js-stop-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register stop JS test service");

    // Part A: real QuickJS async listener awaiting a Promise in `found` resolved by `resolved`.
    let async_js = format!(
        r#"
        import {{ mount, signal }} from "nsh";
        import {{ element, insert }} from "nsh:rt";
        import {{ Mdns }} from "nsh-mdns";

        const status = signal("js-async-waiting");
        let releaseFound;
        const waitForResolved = new Promise((resolve) => {{ releaseFound = resolve; }});
        let foundCompleted = false;
        let resolvedSeen = false;

        const stop = Mdns.browse("{async_type}", async (ev) => {{
          if (ev.kind === "found" && ev.fullname === "{async_fullname}") {{
            await waitForResolved;
            foundCompleted = true;
            if (resolvedSeen) {{
              stop();
              status.set("js-async-ok");
            }}
          }} else if (ev.kind === "resolved" && ev.service && ev.service.fullname === "{async_fullname}") {{
            resolvedSeen = true;
            releaseFound();
            if (foundCompleted) {{
              stop();
              status.set("js-async-ok");
            }}
          }}
        }});

        mount(() => {{
          const el = element("text");
          insert(el, () => status());
          return el;
        }});
        "#,
        async_type = async_type,
        async_fullname = reg_async.fullname,
    );

    let mut async_config = EngineConfig::new(nsh_engine::App::Js(nsh_engine::Bundle::source(async_js)));
    async_config.ui_sets = vec![registry()];
    let mut async_app = nsh_testing::Headless::start(async_config).expect("start JS headless engine (async)");
    async_app
        .wait_for("js-async-ok")
        .expect("async JS listener awaiting Promise in `found` must not deadlock `resolved`");
    drop(async_app);

    // Part B: real QuickJS listener calling `stop()` inside `found` suppresses queued `resolved`.
    let stop_js = format!(
        r#"
        import {{ mount, signal }} from "nsh";
        import {{ element, insert }} from "nsh:rt";
        import {{ MdnsBrowser }} from "nsh-mdns";

        const status = signal("js-stop-waiting");
        const browser = new MdnsBrowser();
        let foundA = 0;
        let resolvedA = 0;
        let resolvedB = 0;
        let stoppedA = false;

        const stopA = browser.browse("{stop_type}", (ev) => {{
          if (ev.kind === "found" && ev.fullname === "{stop_fullname}") {{
            foundA += 1;
            if (!stoppedA) {{
              stoppedA = true;
              stopA();
              setTimeout(() => {{
                const stopB = browser.browse("{stop_type}", (evB) => {{
                  if (evB.kind === "resolved" && evB.service && evB.service.fullname === "{stop_fullname}") {{
                    resolvedB += 1;
                    stopB();
                    browser.close();
                    status.set(`js-stop-ok foundA=${{foundA}} resolvedA=${{resolvedA}} resolvedB=${{resolvedB}}`);
                  }}
                }});
              }}, 300);
            }}
          }} else if (ev.kind === "resolved" && ev.service && ev.service.fullname === "{stop_fullname}") {{
            resolvedA += 1;
          }}
        }});

        mount(() => {{
          const el = element("text");
          insert(el, () => status());
          return el;
        }});
        "#,
        stop_type = stop_type,
        stop_fullname = reg_stop.fullname,
    );

    let mut stop_config = EngineConfig::new(nsh_engine::App::Js(nsh_engine::Bundle::source(stop_js)));
    stop_config.ui_sets = vec![registry()];
    let mut stop_app = nsh_testing::Headless::start(stop_config).expect("start JS headless engine (stop)");
    stop_app
        .wait_for("js-stop-ok foundA=1 resolvedA=0 resolvedB=1")
        .expect("calling stop() inside `found` must suppress queued `resolved` and allow fresh browse B");
    drop(stop_app);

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
fn explicit_invalid_host_name_rejected_without_silent_sanitization() {
    let service_type = test_service_type("ehn");
    let test_port = 5591;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut advertiser = MdnsAdvertiser::new(sys.clone()).expect("create MdnsAdvertiser");

    let invalid_hosts = [
        "",
        "   ",
        "lab/1.local.",
        "lab 1.local.",
        "lab_1.local.",
        "-bad.local.",
        "bad-.local.",
    ];

    for bad_host in invalid_hosts {
        let cfg = MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "bad-explicit-host".to_owned(),
            port: 49_610,
            host_name: Some(bad_host.to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        };
        assert_eq!(
            daemon.register(&cfg).unwrap_err().code(),
            "EINVAL",
            "DaemonHandle::register must reject `{bad_host}` with EINVAL"
        );
        assert_eq!(
            advertiser.register(cfg.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "MdnsAdvertiser::register must reject `{bad_host}` with EINVAL"
        );
        assert_eq!(
            Mdns::register(cfg, sys.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "Mdns::register must reject `{bad_host}` with EINVAL"
        );
    }

    // Valid explicit `.LOCAL.` hostname normalizes cleanly and resolves.
    let registered_explicit = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-explicit-host".to_owned(),
            port: 49_611,
            host_name: Some("lab-1.LOCAL.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("lab-1.LOCAL. should register cleanly");
    assert_eq!(registered_explicit.hostname, "lab-1.local.");

    // Omitted host_name (`None`) auto-detects and registers cleanly.
    let registered_auto = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-auto-host".to_owned(),
            port: 49_612,
            host_name: None,
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("omitted host_name should auto-detect and register cleanly");
    assert!(registered_auto.hostname.ends_with(".local."));

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve valid host_name registrations");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == registered_explicit.fullname
                && svc.hostname.eq_ignore_ascii_case("lab-1.local.")),
        "expected lab-1.local. service in {discovered:?}"
    );
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == registered_auto.fullname),
        "expected auto-host service in {discovered:?}"
    );

    advertiser.close();
    sys.locals.close_all();
    daemon.close();
}

#[cfg(debug_assertions)]
#[test]
fn vm_advertiser_recovers_after_unexpected_daemon_shutdown() {
    let conflict_type = test_service_type("cnf");
    let recover_type = test_service_type("rcv");

    // Pre-register an established service with the u32::MAX suffix so a second daemon
    // probing the same name with a different port triggers upstream `mdns-sd 0.23.1`'s
    // `u32::MAX + 1` panic in debug builds, terminating the VM's daemon thread unexpectedly.
    let peer = DaemonHandle::bind_port(MDNS_PORT).expect("bind conflicting peer daemon");
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_701,
        host_name: Some("peer-conflict-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register established peer service");
    std::thread::sleep(Duration::from_millis(1200));

    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let _ = Mdns::register(
        MdnsRegisterConfig {
            service_type: conflict_type,
            instance_name: "node (4294967295)".to_owned(),
            port: 49_702,
            host_name: Some("vm-conflict-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("initial VM register enqueues before probe conflict");

    // Wait for the probe conflict to terminate the upstream daemon thread and verify
    // `Mdns::has_local_advertiser` detects `DaemonShutdown` and clears the poisoned handle.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Mdns::has_local_advertiser(&sys) {
        assert!(
            Instant::now() < deadline,
            "expected probe conflict to terminate upstream daemon thread and clear MdnsLocal"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Subsequent Mdns::register on the same VM must recover cleanly with a fresh daemon.
    let recovered = Mdns::register(
        MdnsRegisterConfig {
            service_type: recover_type.clone(),
            instance_name: "recovered-node".to_owned(),
            port: 49_703,
            host_name: Some("vm-recovered-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("VM advertiser should recover cleanly after DaemonShutdown");
    assert!(Mdns::has_local_advertiser(&sys));

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&recover_type, MDNS_PORT, Duration::from_millis(1500)))
        .expect("resolve recovered service");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == recovered.fullname && svc.port == 49_703),
        "expected recovered service in {discovered:?}"
    );

    sys.locals.close_all();
    peer.close();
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
fn explicit_empty_addresses_rejected_with_einval() {
    let service_type = test_service_type("eaa");
    let test_port = 5595;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut advertiser = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    let empty_cfg = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "empty-addr-node".to_owned(),
        port: 49_720,
        host_name: Some("empty-addr-host.local.".to_owned()),
        addresses: Some(Vec::new()),
        txt: None,
    };

    assert_eq!(daemon.register(&empty_cfg).unwrap_err().code(), "EINVAL");
    assert_eq!(advertiser.register(empty_cfg.clone()).unwrap_err().code(), Some("EINVAL"));
    assert_eq!(Mdns::register(empty_cfg, sys.clone()).unwrap_err().code(), Some("EINVAL"));
    assert!(
        !Mdns::has_local_advertiser(&sys),
        "failed first Mdns::register with Some(vec![]) must not create VM daemon"
    );

    let rt = new_current_thread_rt();
    let discovered_empty = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(400)))
        .expect("resolve after rejected empty addresses");
    assert!(discovered_empty.is_empty());

    // Control: omitted `addresses: None` enables auto-address detection, and explicit IP works.
    let reg_auto = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "auto-ok".to_owned(),
            port: 49_721,
            host_name: Some("auto-ok-host.local.".to_owned()),
            addresses: None,
            txt: None,
        })
        .expect("omitted addresses should auto-detect");
    assert!(!reg_auto.addresses.is_empty());

    let reg_explicit = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "explicit-ok".to_owned(),
            port: 49_722,
            host_name: Some("explicit-ok-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("explicit IPv4 address should register");
    assert_eq!(reg_explicit.addresses, vec!["127.0.0.1".to_owned()]);

    advertiser.close();
    sys.locals.close_all();
    daemon.close();
}

#[test]
fn js_long_lived_browse_allows_engine_flush_idle_and_still_delivers_events() {
    struct TextSink(std::sync::mpsc::Sender<String>);

    impl nsh_engine::MountSink for TextSink {
        fn submit(&self, batch: nsh_core::MountBatch) {
            for item in batch.items {
                if let nsh_core::MountItem::Text { text, .. } = item {
                    let _ = self.0.send(text.text.clone());
                }
            }
        }
    }

    fn wait_text(rx: &std::sync::mpsc::Receiver<String>, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
                Ok(text) => {
                    if text == expected {
                        return;
                    }
                    seen.push(text);
                },
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {},
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        panic!("timed out waiting for `{expected}`; observed texts: {seen:?}");
    }

    fn flush_idle(control: &nsh_engine::EngineControl) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        control.flush(move |idle| {
            let _ = tx.send(idle);
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("EngineControl::flush should answer")
    }

    let advertiser = DaemonHandle::bind_port(MDNS_PORT).expect("bind advertiser on MDNS_PORT");

    for (label, use_browser_class, tag, port) in [
        ("MdnsBrowser.browse", true, "flb", 49_730u16),
        ("Mdns.browse", false, "flm", 49_731u16),
    ] {
        let service_type = test_service_type(tag);
        let expected_fullname = format!("flush-node.{service_type}");
        let subscribe_js = if use_browser_class {
            format!(
                r#"
                const browser = new MdnsBrowser();
                const stop = browser.browse("{service_type}", (ev) => {{
                  if (ev.kind === "searchStarted") {{
                    status.set("browse-started");
                  }} else if (ev.kind === "resolved" && ev.service && ev.service.fullname === "{expected_fullname}") {{
                    stop();
                    browser.close();
                    status.set("browse-resolved");
                  }}
                }});
                "#
            )
        } else {
            format!(
                r#"
                const stop = Mdns.browse("{service_type}", (ev) => {{
                  if (ev.kind === "searchStarted") {{
                    status.set("browse-started");
                  }} else if (ev.kind === "resolved" && ev.service && ev.service.fullname === "{expected_fullname}") {{
                    stop();
                    status.set("browse-resolved");
                  }}
                }});
                "#
            )
        };

        let js_source = format!(
            r#"
            import {{ mount, signal }} from "nsh";
            import {{ element, insert }} from "nsh:rt";
            import {{ Mdns, MdnsBrowser }} from "nsh-mdns";

            const status = signal("browse-init");
            {subscribe_js}

            mount(() => {{
              const el = element("text");
              insert(el, () => status());
              return el;
            }});
            "#
        );

        let mut config = EngineConfig::new(nsh_engine::App::Js(nsh_engine::Bundle::source(js_source)));
        config.ui_sets = vec![registry()];
        let (tx, rx) = std::sync::mpsc::channel();
        let engine = nsh_engine::Engine::start(config, || nsh_core::ApproxTextEngine, TextSink(tx))
            .expect("start QuickJS engine");
        let control = engine.control();

        wait_text(&rx, "browse-started");
        assert!(
            flush_idle(&control),
            "{label}: EngineControl::flush must report idle = true while a long-lived browse waits"
        );

        let reg = advertiser
            .register(&MdnsRegisterConfig {
                service_type: service_type.clone(),
                instance_name: "flush-node".to_owned(),
                port,
                host_name: Some(format!("flush-host-{tag}.local.")),
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                txt: None,
            })
            .expect("register service after idle flush");
        assert_eq!(reg.fullname, expected_fullname);

        wait_text(&rx, "browse-resolved");
        assert!(
            flush_idle(&control),
            "{label}: EngineControl::flush must report idle = true after browse resolves and stops"
        );

        drop(engine);
        let _ = advertiser.unregister(&reg.fullname);
    }

    advertiser.close();
}

#[test]
fn separate_advertisers_and_mdns_register_share_host_without_spurious_removal() {
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let rt = new_current_thread_rt();

    // Part A: two separate MdnsAdvertiser instances sharing host_name on an isolated port.
    let service_type = test_service_type("adv");
    let test_port = 5597;
    let mut adv_a = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser A");
    let mut adv_b = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser B");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let reg_a = adv_a
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sep-a".to_owned(),
            port: 49_740,
            host_name: Some("shared-sep-adv.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register sep-a on advertiser A");
    let reg_b = adv_b
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sep-b".to_owned(),
            port: 49_741,
            host_name: Some("shared-sep-adv.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register sep-b on advertiser B");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let (mut saw_a, mut saw_b) = (false, false);
        while tokio::time::Instant::now() < deadline && !(saw_a && saw_b) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_a.fullname {
                    saw_a = true;
                } else if svc.fullname == reg_b.fullname {
                    saw_b = true;
                }
            }
        }
        assert!(
            saw_a && saw_b,
            "expected both separate advertisers resolved (a={saw_a}, b={saw_b})"
        );
    });

    // Wait past initial announcements, then unregister sep-a on adv_a.
    std::thread::sleep(Duration::from_millis(1400));
    adv_a
        .unregister(reg_a.fullname.clone())
        .expect("unregister sep-a on advertiser A");

    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2500);
        let (mut saw_a_removed, mut saw_b_removed) = (false, false);
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
            {
                if ev.fullname.as_deref() == Some(reg_a.fullname.as_str()) {
                    saw_a_removed = true;
                } else if ev.fullname.as_deref() == Some(reg_b.fullname.as_str()) {
                    saw_b_removed = true;
                }
            }
        }
        assert!(saw_a_removed, "expected sep-a to emit Removed");
        assert!(
            !saw_b_removed,
            "sep-b on separate MdnsAdvertiser must not receive spurious Removed"
        );
    });

    // Also verify closing adv_a unregisters only adv_a's owned services and preserves sep-b.
    let reg_c = adv_a
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sep-c".to_owned(),
            port: 49_742,
            host_name: Some("shared-sep-adv.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register sep-c on advertiser A");
    std::thread::sleep(Duration::from_millis(1400));
    adv_a.close();

    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2500);
        let (mut saw_c_removed, mut saw_b_removed) = (false, false);
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
            {
                if ev.fullname.as_deref() == Some(reg_c.fullname.as_str()) {
                    saw_c_removed = true;
                } else if ev.fullname.as_deref() == Some(reg_b.fullname.as_str()) {
                    saw_b_removed = true;
                }
            }
        }
        assert!(saw_c_removed, "closing advertiser A should remove its owned sep-c");
        assert!(
            !saw_b_removed,
            "closing advertiser A must not remove sep-b owned by advertiser B"
        );
    });

    let remaining = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve sep-b after advertiser A closed");
    assert!(
        remaining.iter().any(|svc| svc.fullname == reg_b.fullname),
        "sep-b must remain resolvable after advertiser A closed: {remaining:?}"
    );

    drop(stop);
    browser.close();
    adv_b.close();

    // Part B: mixed Mdns::register + MdnsAdvertiser::register sharing host_name on MDNS_PORT.
    let mixed_type = test_service_type("mix");
    let mut adv_mix = MdnsAdvertiser::new(sys.clone()).expect("create mixed advertiser");
    let mut mix_browser = MdnsBrowser::bind_port(MDNS_PORT).expect("bind mixed browser");
    let (mut mix_rx, mix_stop) = mix_browser.browse_stream(&mixed_type).expect("browse mixed");

    let reg_mod = Mdns::register(
        MdnsRegisterConfig {
            service_type: mixed_type.clone(),
            instance_name: "mix-module".to_owned(),
            port: 49_745,
            host_name: Some("shared-mixed-vm.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("register mix-module via Mdns::register");

    let reg_cls = adv_mix
        .register(MdnsRegisterConfig {
            service_type: mixed_type.clone(),
            instance_name: "mix-class".to_owned(),
            port: 49_746,
            host_name: Some("shared-mixed-vm.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register mix-class via MdnsAdvertiser::register");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let (mut saw_mod, mut saw_cls) = (false, false);
        while tokio::time::Instant::now() < deadline && !(saw_mod && saw_cls) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), mix_rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_mod.fullname {
                    saw_mod = true;
                } else if svc.fullname == reg_cls.fullname {
                    saw_cls = true;
                }
            }
        }
        assert!(saw_mod && saw_cls, "expected both mixed services resolved");
    });

    std::thread::sleep(Duration::from_millis(1400));
    adv_mix.close();

    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2500);
        let (mut saw_cls_removed, mut saw_mod_removed) = (false, false);
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), mix_rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
            {
                if ev.fullname.as_deref() == Some(reg_cls.fullname.as_str()) {
                    saw_cls_removed = true;
                } else if ev.fullname.as_deref() == Some(reg_mod.fullname.as_str()) {
                    saw_mod_removed = true;
                }
            }
        }
        assert!(saw_cls_removed, "closing MdnsAdvertiser should remove mix-class");
        assert!(
            !saw_mod_removed,
            "closing MdnsAdvertiser must not spuriously remove Mdns::register's mix-module"
        );
    });

    let remaining_mix = rt
        .block_on(resolve_once_on_port(&mixed_type, MDNS_PORT, Duration::from_millis(1200)))
        .expect("resolve mix-module after MdnsAdvertiser closed");
    assert!(
        remaining_mix.iter().any(|svc| svc.fullname == reg_mod.fullname),
        "mix-module must remain resolvable: {remaining_mix:?}"
    );

    drop(mix_stop);
    mix_browser.close();
    sys.locals.close_all();
}

#[cfg(debug_assertions)]
#[test]
fn daemon_shutdown_direct_register_unregister_close_do_not_deadlock() {
    let conflict_type = test_service_type("dlk");
    let recover_type = test_service_type("dlr");
    let test_port = 5611;

    // Part A: direct DaemonHandle register / unregister / close after upstream thread exit
    // WITHOUT calling is_closed() first (would deadlock on re-entrant `self.registry` lock before fix).
    let peer = DaemonHandle::bind_port(test_port).expect("bind peer daemon");
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_801,
        host_name: Some("dlk-peer.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register established peer");
    std::thread::sleep(Duration::from_millis(1200));

    let victim = DaemonHandle::bind_port(test_port).expect("bind victim daemon");
    let reg = victim
        .register(&MdnsRegisterConfig {
            service_type: conflict_type.clone(),
            instance_name: "node (4294967295)".to_owned(),
            port: 49_802,
            host_name: Some("dlk-victim.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("enqueue conflicting register on victim");

    // Allow probe conflict to terminate victim's daemon thread without touching victim.is_closed().
    std::thread::sleep(Duration::from_millis(1500));

    let started = Instant::now();
    let reg_err = victim
        .register(&MdnsRegisterConfig {
            service_type: recover_type.clone(),
            instance_name: "after-crash".to_owned(),
            port: 49_803,
            host_name: Some("dlk-after.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .unwrap_err();
    assert_eq!(reg_err.code(), "EIO");
    assert!(started.elapsed() < Duration::from_secs(2));

    // Also test direct unregister path without calling is_closed() first on a second victim.
    let victim2 = DaemonHandle::bind_port(test_port).expect("bind victim2 daemon");
    let reg2 = victim2
        .register(&MdnsRegisterConfig {
            service_type: conflict_type.clone(),
            instance_name: "node (4294967295)".to_owned(),
            port: 49_804,
            host_name: Some("dlk-victim2.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("enqueue conflicting register on victim2");
    std::thread::sleep(Duration::from_millis(1500));

    let unreg_err = victim2.unregister(&reg2.fullname).unwrap_err();
    assert_eq!(unreg_err.code(), "EIO");
    victim.close();
    victim2.close();
    peer.close();
    let _ = reg;

    // Part B: direct Mdns::register on VM System skipping Mdns::has_local_advertiser recovers cleanly.
    let vm_conflict_type = test_service_type("dlv");
    let vm_peer = DaemonHandle::bind_port(MDNS_PORT).expect("bind VM peer on MDNS_PORT");
    vm_peer
        .register(&MdnsRegisterConfig {
            service_type: vm_conflict_type.clone(),
            instance_name: "node (4294967295)".to_owned(),
            port: 49_805,
            host_name: Some("dlv-peer.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register VM conflict peer");
    std::thread::sleep(Duration::from_millis(1200));

    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    Mdns::register(
        MdnsRegisterConfig {
            service_type: vm_conflict_type,
            instance_name: "node (4294967295)".to_owned(),
            port: 49_806,
            host_name: Some("dlv-vm.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("enqueue VM conflict");
    std::thread::sleep(Duration::from_millis(1500));

    // Skip has_local_advertiser completely: direct Mdns::register must detect DaemonShutdown
    // without deadlocking, evict the dead daemon, rebuild, and succeed.
    let recovered = Mdns::register(
        MdnsRegisterConfig {
            service_type: recover_type.clone(),
            instance_name: "direct-recovered".to_owned(),
            port: 49_807,
            host_name: Some("dlv-recovered.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("direct Mdns::register should recover without calling has_local_advertiser first");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&recover_type, MDNS_PORT, Duration::from_millis(1500)))
        .expect("resolve directly recovered service");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == recovered.fullname && svc.port == 49_807),
        "expected directly recovered service in {discovered:?}"
    );

    sys.locals.close_all();
    vm_peer.close();
}

#[cfg(debug_assertions)]
#[test]
fn stale_advertiser_cannot_unregister_rebuilt_daemon_service() {
    let conflict_type = test_service_type("sgc");
    let shared_type = test_service_type("sgs");
    let test_port = 5613;

    let peer = DaemonHandle::bind_port(test_port).expect("bind peer");
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_810,
        host_name: Some("sgc-peer.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register peer");
    std::thread::sleep(Duration::from_millis(1200));

    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv_a = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser A");
    let mut adv_b = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser B");

    let mut txt_a = HashMap::new();
    txt_a.insert("owner".to_owned(), "A".to_owned());
    let reg_a = adv_a
        .register(MdnsRegisterConfig {
            service_type: shared_type.clone(),
            instance_name: "shared-x".to_owned(),
            port: 49_811,
            host_name: Some("sg-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt_a),
        })
        .expect("advertiser A registers shared-x");

    // Crash the shared daemon on test_port via conflict on adv_a.
    let _ = adv_a.register(MdnsRegisterConfig {
        service_type: conflict_type,
        instance_name: "node (4294967295)".to_owned(),
        port: 49_812,
        host_name: Some("sgc-vm.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    });
    std::thread::sleep(Duration::from_millis(1500));

    // Advertiser B rebuilds the daemon on test_port and registers the exact same fullname.
    let mut txt_b = HashMap::new();
    txt_b.insert("owner".to_owned(), "B".to_owned());
    let reg_b = adv_b
        .register(MdnsRegisterConfig {
            service_type: shared_type.clone(),
            instance_name: "shared-x".to_owned(),
            port: 49_813,
            host_name: Some("sg-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: Some(txt_b),
        })
        .expect("advertiser B registers shared-x on rebuilt daemon");
    assert_eq!(reg_a.fullname, reg_b.fullname);

    // Stale advertiser A attempting unregister or close must NOT affect B's service on the rebuilt daemon.
    assert!(adv_a.unregister(reg_a.fullname.clone()).is_err());
    adv_a.close();

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&shared_type, test_port, Duration::from_millis(1500)))
        .expect("resolve B's shared-x after stale A unregister/close");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == reg_b.fullname)
        .expect("B's service must remain resolvable after stale A unregister/close");
    assert_eq!(svc.port, 49_813);
    assert_eq!(svc.txt.get("owner").map(String::as_str), Some("B"));

    adv_b.close();
    sys.locals.close_all();
    peer.close();
}

#[test]
fn advertiser_queue_full_preserves_ownership_and_close_retries() {
    let service_type = test_service_type("qfl");
    let test_port = 5599;
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    let target = adv
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "qfl-target".to_owned(),
            port: 49_820,
            host_name: Some("qfl-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register target");

    // Rapidly enqueue >100 explicit-address registrations to pressure the 100-slot command queue.
    let mut saw_queue_pressure = false;
    for i in 0..160u16 {
        let res = adv.register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: format!("qfl-pad-{i}"),
            port: 50_000 + i,
            host_name: Some("qfl-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        });
        if res.is_err() {
            saw_queue_pressure = true;
            break;
        }
    }

    // Attempt unregister immediately; if queue is full (`EIO`), ownership must be retained so retry succeeds.
    match adv.unregister(target.fullname.clone()) {
        Ok(()) => {},
        Err(err) => {
            assert_eq!(err.code(), Some("EIO"), "expected EIO on queue full, not ENOENT");
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                std::thread::sleep(Duration::from_millis(20));
                match adv.unregister(target.fullname.clone()) {
                    Ok(()) => break,
                    Err(retry_err) if retry_err.code() == Some("EIO") && Instant::now() < deadline => {},
                    Err(retry_err) => {
                        panic!("retry unregister after queue full failed unexpectedly: {retry_err:?}")
                    },
                }
            }
        },
    }

    // Saturate the queue again and close the last advertiser immediately.
    for i in 0..160u16 {
        let _ = adv.register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: format!("qfl-close-{i}"),
            port: 50_300 + i,
            host_name: Some("qfl-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        });
    }
    adv.close();
    let _ = saw_queue_pressure;

    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + Duration::from_secs(6);
        while linux_udp_port_is_bound(test_port) {
            assert!(
                Instant::now() < deadline,
                "UDP port {test_port} remained bound after closing last advertiser under queue pressure"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(600)))
        .expect("resolve after closing advertiser");
    assert!(
        discovered.is_empty(),
        "no services should remain advertised after last advertiser closed: {discovered:?}"
    );

    sys.locals.close_all();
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

#[test]
fn shared_host_sibling_matches_actual_mdns_normalized_hostname() {
    let service_type = test_service_type("nrm");
    let test_port = 5603;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let reg_a = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "norm-a".to_owned(),
            port: 49_840,
            host_name: Some("lab.local.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register lab.local.local.");
    let reg_b = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "norm-b".to_owned(),
            port: 49_841,
            host_name: Some("lab.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register lab.local.");

    assert_eq!(reg_a.hostname, "lab.local.");
    assert_eq!(reg_b.hostname, "lab.local.");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let (mut saw_a, mut saw_b) = (false, false);
        while tokio::time::Instant::now() < deadline && !(saw_a && saw_b) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_a.fullname {
                    saw_a = true;
                } else if svc.fullname == reg_b.fullname {
                    saw_b = true;
                }
            }
        }
        assert!(saw_a && saw_b, "expected both norm-a and norm-b resolved");
    });

    std::thread::sleep(Duration::from_millis(1400));
    advertiser.unregister(&reg_a.fullname).expect("unregister norm-a");

    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2500);
        let (mut saw_a_removed, mut saw_b_removed) = (false, false);
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
            {
                if ev.fullname.as_deref() == Some(reg_a.fullname.as_str()) {
                    saw_a_removed = true;
                } else if ev.fullname.as_deref() == Some(reg_b.fullname.as_str()) {
                    saw_b_removed = true;
                }
            }
        }
        assert!(saw_a_removed, "expected norm-a to emit Removed");
        assert!(
            !saw_b_removed,
            "norm-b sharing actual mdns-sd hostname `lab.local.` must not emit spurious Removed"
        );
    });

    let remaining = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve norm-b");
    assert!(
        remaining.iter().any(|svc| svc.fullname == reg_b.fullname),
        "norm-b must remain resolvable: {remaining:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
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
fn receiver_filters_invalid_empty_txt_keys_while_preserving_valid_entries() {
    let service_type = test_service_type("ftk");
    let fullname = format!("ftk-node.{service_type}");
    let host_name = "ftk-host.local.";
    let test_port = 5607;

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

    // Build real TXT RDATA containing invalid `=bad` (empty key) followed by valid entries.
    let mut txt_rdata = Vec::new();
    for entry in [
        b"=bad".as_slice(),
        b"ok=1".as_slice(),
        b"flag".as_slice(),
        b"empty=".as_slice(),
        &[b'b', b'i', b'n', b'=', 0xff, 0x00, 0xfe],
    ] {
        txt_rdata.push(u8::try_from(entry.len()).expect("entry <= 255"));
        txt_rdata.extend_from_slice(entry);
    }

    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);
    let mut ptr_rdata = Vec::new();
    encode_dns_name(&mut ptr_rdata, &fullname);
    push_dns_rr(&mut pkt, &service_type, 12, 0x0001, 120, &ptr_rdata);
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&49_860u16.to_be_bytes());
    encode_dns_name(&mut srv_rdata, host_name);
    push_dns_rr(&mut pkt, &fullname, 33, 0x8001, 120, &srv_rdata);
    push_dns_rr(&mut pkt, &fullname, 16, 0x8001, 120, &txt_rdata);
    push_dns_rr(&mut pkt, host_name, 1, 0x8001, 120, &std::net::Ipv4Addr::LOCALHOST.octets());

    let stop_sender = Arc::new(AtomicBool::new(false));
    let sender_stop = Arc::clone(&stop_sender);
    let sender = std::thread::spawn(move || {
        let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
        let sockets: Vec<std::net::UdpSocket> = joined_v4_addrs
            .iter()
            .filter_map(|addr| {
                let s = std::net::UdpSocket::bind((*addr, 0)).ok()?;
                let _ = s.set_multicast_loop_v4(true);
                Some(s)
            })
            .collect();
        while !sender_stop.load(Ordering::Acquire) {
            for s in &sockets {
                let _ = s.send_to(&pkt, dest);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    });

    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();
    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let via_browse = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == fullname
            {
                return svc;
            }
        }
        panic!("expected browse to resolve {fullname}");
    });

    let via_once = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve_once_on_port")
        .into_iter()
        .find(|svc| svc.fullname == fullname)
        .expect("expected resolve_once to resolve service");

    stop_sender.store(true, Ordering::Release);
    sender.join().expect("join sender");

    for svc in [&via_browse, &via_once] {
        assert!(
            !svc.txt.contains_key(""),
            "invalid empty TXT key must be filtered from txt: {:?}",
            svc.txt
        );
        assert!(
            !svc.txt_raw.contains_key(""),
            "invalid empty TXT key must be filtered from txt_raw: {:?}",
            svc.txt_raw
        );
        assert_eq!(svc.txt.get("ok").map(String::as_str), Some("1"));
        assert_eq!(svc.txt_raw.get("ok"), Some(&Some(b"1".to_vec())));
        assert_eq!(svc.txt_raw.get("flag"), Some(&None));
        assert_eq!(svc.txt_raw.get("empty"), Some(&Some(Vec::new())));
        assert_eq!(svc.txt_raw.get("bin"), Some(&Some(vec![0xff, 0x00, 0xfe])));
    }

    drop(stop);
    browser.close();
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
fn close_if_idle_does_not_close_daemon_with_concurrent_registration() {
    let pad_type = test_service_type("cip");
    let survive_type = test_service_type("cis");
    let vm_survive_type = test_service_type("civ");
    let test_port = 5615;

    // Part A: isolated port with two MdnsAdvertiser handles where adv1 closes under queue pressure
    // while adv2 immediately opens and registers a fresh service.
    let sys_a = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv1 = MdnsAdvertiser::new_on_port(sys_a.clone(), test_port).expect("create adv1");
    for i in 0..160u16 {
        let _ = adv1.register(MdnsRegisterConfig {
            service_type: pad_type.clone(),
            instance_name: format!("cip-pad-{i}"),
            port: 51_000 + i,
            host_name: Some("cip-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        });
    }
    adv1.close();

    let mut adv2 = MdnsAdvertiser::new_on_port(sys_a.clone(), test_port).expect("create adv2");
    let deadline = Instant::now() + Duration::from_secs(3);
    let survived_a = loop {
        match adv2.register(MdnsRegisterConfig {
            service_type: survive_type.clone(),
            instance_name: "survive-a".to_owned(),
            port: 51_200,
            host_name: Some("cip-survive-a.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        }) {
            Ok(info) => break info,
            Err(err) if err.code() == Some("EIO") && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            },
            Err(err) => panic!("adv2 register failed unexpectedly: {err:?}"),
        }
    };

    // Wait for adv1's background retry task to drain and attempt `close_if_idle`.
    std::thread::sleep(Duration::from_millis(1200));

    let rt = new_current_thread_rt();
    let discovered_a = rt
        .block_on(resolve_once_on_port(&survive_type, test_port, Duration::from_millis(1500)))
        .expect("resolve survive-a");
    assert!(
        discovered_a
            .iter()
            .any(|svc| svc.fullname == survived_a.fullname && svc.port == 51_200),
        "adv2 service must remain discoverable after adv1 background close_if_idle: {discovered_a:?}"
    );
    adv2.close();
    sys_a.locals.close_all();

    // Part B: MdnsAdvertiser on MDNS_PORT closes under queue pressure (open handle count drops to 0)
    // while `Mdns::register` concurrently registers a VM-scoped service (handle count remains 0).
    let sys_b = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv_vm = MdnsAdvertiser::new(sys_b.clone()).expect("create MDNS_PORT advertiser");
    for i in 0..160u16 {
        let _ = adv_vm.register(MdnsRegisterConfig {
            service_type: pad_type.clone(),
            instance_name: format!("civ-pad-{i}"),
            port: 51_300 + i,
            host_name: Some("civ-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        });
    }
    adv_vm.close();

    let vm_deadline = Instant::now() + Duration::from_secs(3);
    let survived_vm = loop {
        match Mdns::register(
            MdnsRegisterConfig {
                service_type: vm_survive_type.clone(),
                instance_name: "survive-vm".to_owned(),
                port: 51_500,
                host_name: Some("civ-survive.local.".to_owned()),
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                txt: None,
            },
            sys_b.clone(),
        ) {
            Ok(info) => break info,
            Err(err) if err.code() == Some("EIO") && Instant::now() < vm_deadline => {
                std::thread::sleep(Duration::from_millis(10));
            },
            Err(err) => panic!("Mdns::register failed unexpectedly: {err:?}"),
        }
    };

    // Wait for adv_vm's background retry task to finish and call `close_if_idle`.
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        Mdns::has_local_advertiser(&sys_b),
        "VM advertiser daemon must remain open while Mdns::register service is active"
    );

    let discovered_vm = rt
        .block_on(resolve_once_on_port(&vm_survive_type, MDNS_PORT, Duration::from_millis(1500)))
        .expect("resolve survive-vm");
    assert!(
        discovered_vm
            .iter()
            .any(|svc| svc.fullname == survived_vm.fullname && svc.port == 51_500),
        "Mdns::register service must remain discoverable after adv_vm background close_if_idle: {discovered_vm:?}"
    );

    sys_b.locals.close_all();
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
fn immediate_reregister_survives_stale_unregister_goodbye_retransmission() {
    let service_type = test_service_type("irg");
    let test_port = 5619;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let lower_cfg = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "rereg-lower".to_owned(),
        port: 49_910,
        host_name: Some("irg-lower-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };
    let mixed_cfg = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "ReregMixed".to_owned(),
        port: 49_911,
        host_name: Some("irg-mixed-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };

    let reg_lower = advertiser.register(&lower_cfg).expect("register rereg-lower");
    let reg_mixed = advertiser.register(&mixed_cfg).expect("register ReregMixed");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let (mut saw_lower, mut saw_mixed) = (false, false);
        while tokio::time::Instant::now() < deadline && !(saw_lower && saw_mixed) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_lower.fullname {
                    saw_lower = true;
                } else if svc.fullname == reg_mixed.fullname {
                    saw_mixed = true;
                }
            }
        }
        assert!(
            saw_lower && saw_mixed,
            "expected initial resolve for both lower and mixed instances"
        );
    });

    // Advance past mdns-sd's 1000ms per-record multicast rate-limit window, then unregister
    // and immediately re-register both services inside the 120ms goodbye-resend window.
    std::thread::sleep(Duration::from_millis(1200));

    advertiser
        .unregister(&reg_lower.fullname)
        .expect("unregister rereg-lower");
    let reg_lower_2 = advertiser.register(&lower_cfg).expect("re-register rereg-lower");
    assert_eq!(reg_lower.fullname, reg_lower_2.fullname);

    advertiser
        .unregister(&reg_mixed.fullname)
        .expect("unregister ReregMixed");
    let reg_mixed_2 = advertiser.register(&mixed_cfg).expect("re-register ReregMixed");
    assert_eq!(reg_mixed.fullname, reg_mixed_2.fullname);

    // Wait past the +120ms goodbye resend, +1120ms 1s cache expiry, and +1400ms recovery tap,
    // verifying the long-lived browser observes live state (not left permanently removed).
    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2400);
        let mut lower_present = true;
        let mut mixed_present = true;
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
                match ev.kind {
                    MdnsEventKind::Resolved => {
                        if let Some(svc) = ev.service {
                            if svc.fullname == reg_lower_2.fullname {
                                lower_present = true;
                            } else if svc.fullname == reg_mixed_2.fullname {
                                mixed_present = true;
                            }
                        }
                    },
                    MdnsEventKind::Removed => {
                        if ev.fullname.as_deref() == Some(reg_lower_2.fullname.as_str()) {
                            lower_present = false;
                        } else if ev.fullname.as_deref() == Some(reg_mixed_2.fullname.as_str()) {
                            mixed_present = false;
                        }
                    },
                    _ => {},
                }
            }
        }
        assert!(lower_present, "rereg-lower must remain present on long-lived browser");
        assert!(mixed_present, "ReregMixed must remain present on long-lived browser");
    });

    // Fresh independent resolver must discover both re-registered services.
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve after immediate re-register");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == reg_lower_2.fullname && svc.port == 49_910),
        "rereg-lower must remain discoverable: {discovered:?}"
    );
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == reg_mixed_2.fullname && svc.port == 49_911),
        "ReregMixed must remain discoverable: {discovered:?}"
    );

    // Unregistering during the re-announce window must NOT resurrect either service.
    advertiser
        .unregister(&reg_lower_2.fullname)
        .expect("final unregister rereg-lower");
    advertiser
        .unregister(&reg_mixed_2.fullname)
        .expect("final unregister ReregMixed");
    std::thread::sleep(Duration::from_millis(1600));
    let after_final = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1000)))
        .expect("resolve after final unregister");
    assert!(
        after_final.is_empty(),
        "services unregistered after re-register must not be resurrected: {after_final:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
}

#[cfg(debug_assertions)]
#[test]
fn auto_address_register_propagates_daemon_shutdown_and_recovers() {
    let conflict_type = test_service_type("aac");
    let probe_type = test_service_type("aap");
    let recover_type = test_service_type("aar");
    let test_port = 5621;

    // Part A: direct DaemonHandle auto-address (`addresses: None`) must propagate EIO on
    // DaemonShutdown instead of returning Ok with empty addresses on a dead daemon.
    let peer = DaemonHandle::bind_port(test_port).expect("bind peer");
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_920,
        host_name: Some("aac-peer.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register peer conflict");
    std::thread::sleep(Duration::from_millis(1200));

    let victim = DaemonHandle::bind_port(test_port).expect("bind victim");
    victim
        .register(&MdnsRegisterConfig {
            service_type: conflict_type,
            instance_name: "node (4294967295)".to_owned(),
            port: 49_921,
            host_name: Some("aac-victim.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("enqueue victim conflict");

    // Repeatedly invoke auto-address register across the probe-conflict crash window:
    // once DaemonShutdown occurs, register MUST return EIO (never Ok with empty addresses
    // on an already-dead daemon).
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seq = 0u16;
    let mut observed_eio = false;
    while Instant::now() < deadline {
        seq = seq.wrapping_add(1);
        match victim.register(&MdnsRegisterConfig {
            service_type: probe_type.clone(),
            instance_name: format!("aa-probe-{seq}"),
            port: 49_930 + (seq % 100),
            host_name: Some("aac-probe-host.local.".to_owned()),
            addresses: None,
            txt: None,
        }) {
            Ok(info) => {
                if info.addresses.is_empty() {
                    assert!(
                        !victim.is_closed(),
                        "auto-address register must not return Ok with empty addresses after DaemonShutdown"
                    );
                }
                std::thread::sleep(Duration::from_millis(40));
            },
            Err(err) => {
                assert_eq!(err.code(), "EIO");
                observed_eio = true;
                break;
            },
        }
    }
    assert!(observed_eio, "expected auto-address register to observe DaemonShutdown as EIO");
    assert!(victim.is_closed());
    victim.close();
    peer.close();

    // Part B: VM `Mdns::register` with `addresses: None` recovers cleanly after DaemonShutdown.
    let vm_conflict_type = test_service_type("aav");
    let vm_peer = DaemonHandle::bind_port(MDNS_PORT).expect("bind MDNS_PORT peer");
    vm_peer
        .register(&MdnsRegisterConfig {
            service_type: vm_conflict_type.clone(),
            instance_name: "node (4294967295)".to_owned(),
            port: 49_925,
            host_name: Some("aav-peer.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register MDNS_PORT peer");
    std::thread::sleep(Duration::from_millis(1200));

    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    Mdns::register(
        MdnsRegisterConfig {
            service_type: vm_conflict_type,
            instance_name: "node (4294967295)".to_owned(),
            port: 49_926,
            host_name: Some("aav-vm.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        sys.clone(),
    )
    .expect("enqueue MDNS_PORT conflict");
    std::thread::sleep(Duration::from_millis(1500));

    let recovered = Mdns::register(
        MdnsRegisterConfig {
            service_type: recover_type.clone(),
            instance_name: "auto-addr-recovered".to_owned(),
            port: 49_927,
            host_name: Some("aav-recovered.local.".to_owned()),
            addresses: None,
            txt: None,
        },
        sys.clone(),
    )
    .expect("Mdns::register with addresses: None should recover cleanly after DaemonShutdown");
    assert!(
        !recovered.addresses.is_empty(),
        "recovered auto-address snapshot should contain local interface addresses"
    );

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&recover_type, MDNS_PORT, Duration::from_millis(1500)))
        .expect("resolve recovered auto-address service");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == recovered.fullname && svc.port == 49_927),
        "expected recovered auto-address service in {discovered:?}"
    );

    sys.locals.close_all();
    vm_peer.close();
}

#[test]
fn unspecified_explicit_addresses_rejected_with_einval() {
    let service_type = test_service_type("unp");
    let test_port = 5623;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut advertiser = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    let invalid_cases = [
        vec!["0.0.0.0".to_owned()],
        vec!["::".to_owned()],
        vec!["127.0.0.1".to_owned(), "0.0.0.0".to_owned()],
        vec!["127.0.0.1".to_owned(), "::".to_owned()],
    ];

    for addrs in invalid_cases {
        let cfg = MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "unspec-node".to_owned(),
            port: 49_940,
            host_name: Some("unspec-host.local.".to_owned()),
            addresses: Some(addrs.clone()),
            txt: None,
        };
        assert_eq!(
            daemon.register(&cfg).unwrap_err().code(),
            "EINVAL",
            "DaemonHandle::register must reject unspecified addresses `{addrs:?}`"
        );
        assert_eq!(
            advertiser.register(cfg.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "MdnsAdvertiser::register must reject unspecified addresses `{addrs:?}`"
        );
        assert_eq!(
            Mdns::register(cfg, sys.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "Mdns::register must reject unspecified addresses `{addrs:?}`"
        );
    }

    assert!(
        !Mdns::has_local_advertiser(&sys),
        "invalid unspecified addresses on first Mdns::register must not allocate a VM daemon"
    );

    // Valid service followed by invalid unspecified-address update must keep original intact.
    let valid = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-unspec-guard".to_owned(),
            port: 49_941,
            host_name: Some("unspec-valid-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register valid explicit address service");

    let bad_update = daemon.register(&MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "valid-unspec-guard".to_owned(),
        port: 49_942,
        host_name: Some("unspec-valid-host.local.".to_owned()),
        addresses: Some(vec!["0.0.0.0".to_owned()]),
        txt: None,
    });
    assert_eq!(bad_update.unwrap_err().code(), "EINVAL");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve valid service");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == valid.fullname)
        .expect("valid service must remain discoverable after rejected unspecified-address update");
    assert_eq!(svc.port, 49_941);
    assert!(svc.addresses.iter().any(|a| a == "127.0.0.1"));

    advertiser.close();
    sys.locals.close_all();
    daemon.close();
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
fn repeated_immediate_reregister_preserves_recovery_reannounce() {
    let service_type = test_service_type("rr2");
    let test_port = 5627;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let mixed_cfg = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "ReregMixedTwice".to_owned(),
        port: 49_950,
        host_name: Some("rr2-mixed-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };

    let reg_initial = advertiser.register(&mixed_cfg).expect("initial register");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == reg_initial.fullname)
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "expected initial resolve for ReregMixedTwice");
    });

    // Wait until the browser's proactive browse backoff interval exceeds our 2.4s observation
    // window (initial queries at 0s, +1s, +3s -> next query at +7s) and past the 1s rate limit.
    std::thread::sleep(Duration::from_millis(3500));

    // Unregister, then immediately call `register` TWICE within the 120ms goodbye-resend window.
    advertiser
        .unregister(&reg_initial.fullname)
        .expect("unregister ReregMixedTwice");
    let reg_1 = advertiser.register(&mixed_cfg).expect("first re-register");
    let reg_2 = advertiser
        .register(&mixed_cfg)
        .expect("second immediate re-register");
    assert_eq!(reg_1.fullname, reg_initial.fullname);
    assert_eq!(reg_2.fullname, reg_initial.fullname);

    // Observe for 2.4s (past +120ms goodbye resend, +1120ms 1s expiry, and +1400ms recovery tap).
    rt.block_on(async {
        let observe_until = tokio::time::Instant::now() + Duration::from_millis(2400);
        let mut present = true;
        while tokio::time::Instant::now() < observe_until {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
                match ev.kind {
                    MdnsEventKind::Resolved
                        if ev
                            .service
                            .as_ref()
                            .is_some_and(|svc| svc.fullname == reg_2.fullname) =>
                    {
                        present = true;
                    },
                    MdnsEventKind::Removed if ev.fullname.as_deref() == Some(reg_2.fullname.as_str()) => {
                        present = false;
                    },
                    _ => {},
                }
            }
        }
        assert!(
            present,
            "second immediate re-register must keep ReregMixedTwice resolved on long-lived browser"
        );
    });

    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve after double immediate re-register");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == reg_2.fullname && svc.port == 49_950),
        "ReregMixedTwice must remain discoverable after double immediate re-register: {discovered:?}"
    );

    // Unregistering while recovery tasks are pending must NOT resurrect the removed service.
    advertiser
        .unregister(&reg_2.fullname)
        .expect("unregister before double-re-reg abort test");
    let _ = advertiser.register(&mixed_cfg).expect("re-register A");
    let _ = advertiser.register(&mixed_cfg).expect("re-register B");
    std::thread::sleep(Duration::from_millis(100));
    advertiser
        .unregister(&reg_2.fullname)
        .expect("final unregister during recovery window");
    std::thread::sleep(Duration::from_millis(1600));

    let after_final = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1000)))
        .expect("resolve after final unregister");
    assert!(
        after_final.is_empty(),
        "unregistered service must not be resurrected by pending recovery tasks: {after_final:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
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
fn multicast_explicit_addresses_rejected_with_einval() {
    let service_type = test_service_type("mca");
    let test_port = 5637;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut advertiser = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    let invalid_cases = [
        vec!["224.0.0.251".to_owned()],
        vec!["ff02::fb".to_owned()],
        vec!["127.0.0.1".to_owned(), "224.0.0.251".to_owned()],
        vec!["127.0.0.1".to_owned(), "ff02::fb".to_owned()],
    ];

    for addrs in invalid_cases {
        let cfg = MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "mcast-node".to_owned(),
            port: 49_980,
            host_name: Some("mcast-host.local.".to_owned()),
            addresses: Some(addrs.clone()),
            txt: None,
        };
        assert_eq!(
            daemon.register(&cfg).unwrap_err().code(),
            "EINVAL",
            "DaemonHandle::register must reject multicast addresses `{addrs:?}`"
        );
        assert_eq!(
            advertiser.register(cfg.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "MdnsAdvertiser::register must reject multicast addresses `{addrs:?}`"
        );
        assert_eq!(
            Mdns::register(cfg, sys.clone()).unwrap_err().code(),
            Some("EINVAL"),
            "Mdns::register must reject multicast addresses `{addrs:?}`"
        );
    }

    assert!(
        !Mdns::has_local_advertiser(&sys),
        "invalid multicast addresses on first Mdns::register must not allocate a VM daemon"
    );

    // Valid service followed by invalid multicast-address update must keep original discoverable.
    let valid = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-mcast-guard".to_owned(),
            port: 49_981,
            host_name: Some("mcast-valid-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register valid explicit address service");

    for bad_addr in ["224.0.0.251", "ff02::fb"] {
        let bad_update = daemon.register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-mcast-guard".to_owned(),
            port: 49_982,
            host_name: Some("mcast-valid-host.local.".to_owned()),
            addresses: Some(vec![bad_addr.to_owned()]),
            txt: None,
        });
        assert_eq!(
            bad_update.unwrap_err().code(),
            "EINVAL",
            "updating with multicast `{bad_addr}` must fail with EINVAL"
        );
    }

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve valid service after rejected multicast updates");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == valid.fullname)
        .expect("valid service must remain discoverable after rejected multicast-address updates");
    assert_eq!(svc.port, 49_981);
    assert!(svc.addresses.iter().any(|a| a == "127.0.0.1"));

    advertiser.close();
    sys.locals.close_all();
    daemon.close();
}

fn system_with_socket_grants(grants: &[&str]) -> System {
    let mut caps = Capabilities::default();
    for grant in grants {
        caps.network
            .sockets
            .push(SocketGrant::new(grant).expect("valid socket grant"));
    }
    System::new(
        Arc::new(Access {
            declared: caps,
            granted: None,
        }),
        None,
        TrustedPaths::default(),
        Quotas::default(),
    )
}

#[test]
fn single_family_authorization_restricts_mdns_daemon_and_traffic() {
    let unrestricted = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    assert_eq!(authorize_mdns(&unrestricted, MDNS_PORT).unwrap(), MdnsAddressFamilies::BOTH);

    let v4_sys = system_with_socket_grants(&["224.0.0.251:5353"]);
    assert_eq!(authorize_mdns(&v4_sys, MDNS_PORT).unwrap(), MdnsAddressFamilies::IPV4_ONLY);

    let v6_sys = system_with_socket_grants(&["[ff02::fb]:5353"]);
    assert_eq!(authorize_mdns(&v6_sys, MDNS_PORT).unwrap(), MdnsAddressFamilies::IPV6_ONLY);

    let refused = unrestricted
        .clone()
        .with_refuse_connections(Some(Arc::new(|target| {
            JsError::Error(format!("blocked {target}")).with_code("ECONNREFUSED")
        })));
    assert_eq!(authorize_mdns(&refused, MDNS_PORT).unwrap_err().code(), Some("ECONNREFUSED"));

    let denied_sys = system_with_socket_grants(&[]);
    assert_eq!(
        authorize_mdns(&denied_sys, MDNS_PORT).unwrap_err().code(),
        Some(nsh_core::element::codes::ACCESS_DENIED)
    );

    // Real traffic isolation on dedicated port 5639.
    let service_type = test_service_type("sfa");
    let test_port = 5639;
    let v4_daemon = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV4_ONLY)
        .expect("bind IPv4-only");
    let v6_daemon = DaemonHandle::bind_port_with_families(test_port, MdnsAddressFamilies::IPV6_ONLY)
        .expect("bind IPv6-only");
    assert_eq!(v4_daemon.address_families(), MdnsAddressFamilies::IPV4_ONLY);
    assert_eq!(v6_daemon.address_families(), MdnsAddressFamilies::IPV6_ONLY);

    // Disallowed explicit address families must be rejected with EINVAL.
    assert_eq!(
        v4_daemon
            .register(&MdnsRegisterConfig {
                service_type: service_type.clone(),
                instance_name: "bad-v6-on-v4".to_owned(),
                port: 49_983,
                host_name: Some("sfa-v4.local.".to_owned()),
                addresses: Some(vec!["::1".to_owned()]),
                txt: None,
            })
            .unwrap_err()
            .code(),
        "EINVAL"
    );
    assert_eq!(
        v6_daemon
            .register(&MdnsRegisterConfig {
                service_type: service_type.clone(),
                instance_name: "bad-v4-on-v6".to_owned(),
                port: 49_984,
                host_name: Some("sfa-v6.local.".to_owned()),
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                txt: None,
            })
            .unwrap_err()
            .code(),
        "EINVAL"
    );

    // Auto-address snapshots must only include addresses from the permitted family.
    let v4_auto = v4_daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "sfa-v4-auto".to_owned(),
            port: 49_985,
            host_name: Some("sfa-v4-auto.local.".to_owned()),
            addresses: None,
            txt: None,
        })
        .expect("register IPv4-only auto-addr service");
    assert!(
        v4_auto
            .addresses
            .iter()
            .all(|addr| addr.parse::<std::net::Ipv4Addr>().is_ok()),
        "IPv4-only daemon auto-address snapshot must not contain IPv6 addresses: {:?}",
        v4_auto.addresses
    );

    let v6_auto = v6_daemon
        .register(&MdnsRegisterConfig {
            service_type: test_service_type("sf6"),
            instance_name: "sfa-v6-auto".to_owned(),
            port: 49_986,
            host_name: Some("sfa-v6-auto.local.".to_owned()),
            addresses: None,
            txt: None,
        })
        .expect("register IPv6-only auto-addr service");
    assert!(
        v6_auto
            .addresses
            .iter()
            .all(|addr| addr.parse::<std::net::Ipv4Addr>().is_err()),
        "IPv6-only daemon auto-address snapshot must not contain IPv4 addresses: {:?}",
        v6_auto.addresses
    );

    // IPv4-only resolver sees `sfa-v4-auto`, while IPv6-only resolver does NOT receive IPv4 traffic.
    let rt = new_current_thread_rt();
    let via_v4 = rt
        .block_on(resolve_once_on_port_with_families(
            &service_type,
            test_port,
            MdnsAddressFamilies::IPV4_ONLY,
            Duration::from_millis(1200),
        ))
        .expect("resolve via IPv4-only");
    assert!(
        via_v4.iter().any(|svc| svc.fullname == v4_auto.fullname),
        "IPv4-only resolver should discover IPv4-only service: {via_v4:?}"
    );

    let via_v6 = rt
        .block_on(resolve_once_on_port_with_families(
            &service_type,
            test_port,
            MdnsAddressFamilies::IPV6_ONLY,
            Duration::from_millis(700),
        ))
        .expect("resolve via IPv6-only");
    assert!(
        via_v6.is_empty(),
        "IPv6-only resolver must not discover IPv4-only service: {via_v6:?}"
    );

    v4_daemon.close();
    v6_daemon.close();

    // NSH API surface (`MdnsBrowser`, `Mdns::register`, `Mdns::resolve_once`) enforces family grants.
    let mut b_v4 = MdnsBrowser::new(v4_sys.clone()).expect("IPv4-only browser");
    let mut b_v6 = MdnsBrowser::new(v6_sys.clone()).expect("IPv6-only browser");
    assert_eq!(b_v4.address_families(), MdnsAddressFamilies::IPV4_ONLY);
    assert_eq!(b_v6.address_families(), MdnsAddressFamilies::IPV6_ONLY);
    b_v4.close();
    b_v6.close();

    let nsh_type = test_service_type("sfn");
    // v6-only sandbox must reject IPv4 explicit address without allocating a VM daemon.
    assert_eq!(
        Mdns::register(
            MdnsRegisterConfig {
                service_type: nsh_type.clone(),
                instance_name: "blocked-v4".to_owned(),
                port: 49_987,
                host_name: Some("sfn-v6.local.".to_owned()),
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                txt: None,
            },
            v6_sys.clone(),
        )
        .unwrap_err()
        .code(),
        Some("EINVAL")
    );
    assert!(!Mdns::has_local_advertiser(&v6_sys));

    let registered_v4 = Mdns::register(
        MdnsRegisterConfig {
            service_type: nsh_type.clone(),
            instance_name: "allowed-v4".to_owned(),
            port: 49_988,
            host_name: Some("sfn-v4.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        },
        v4_sys.clone(),
    )
    .expect("v4-only sandbox registers IPv4 service");

    let nsh_v4_res = rt
        .block_on(Mdns::resolve_once(nsh_type.clone(), Some(1200), v4_sys.clone()))
        .expect("v4-only resolve_once");
    assert!(
        nsh_v4_res
            .iter()
            .any(|svc| svc.fullname == registered_v4.fullname),
        "v4-only Mdns::resolve_once should discover v4 service: {nsh_v4_res:?}"
    );
    let nsh_v6_res = rt
        .block_on(Mdns::resolve_once(nsh_type, Some(700), v6_sys.clone()))
        .expect("v6-only resolve_once");
    assert!(
        nsh_v6_res.is_empty(),
        "v6-only Mdns::resolve_once must not discover v4-only service: {nsh_v6_res:?}"
    );

    v4_sys.locals.close_all();
    v6_sys.locals.close_all();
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

#[test]
fn shared_host_recovery_survives_sibling_reregister_on_same_host() {
    let service_type = test_service_type("shr");
    let test_port = 5643;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let cfg_a = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "shr-a".to_owned(),
        port: 49_990,
        host_name: Some("shr-shared-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };
    let cfg_b_v1 = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "SiblingB".to_owned(),
        port: 49_991,
        host_name: Some("shr-shared-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };
    let cfg_b_v2 = MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "SiblingB".to_owned(),
        port: 49_992,
        host_name: Some("shr-shared-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    };

    let reg_a = advertiser.register(&cfg_a).expect("register A");
    let reg_b = advertiser.register(&cfg_b_v1).expect("register SiblingB");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let (mut saw_a, mut saw_b) = (false, false);
        while tokio::time::Instant::now() < deadline && !(saw_a && saw_b) {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                if svc.fullname == reg_a.fullname {
                    saw_a = true;
                } else if svc.fullname == reg_b.fullname {
                    saw_b = true;
                }
            }
        }
        assert!(saw_a && saw_b, "expected initial resolve for A and SiblingB");
    });

    // Wait until the long-lived browser enters its backoff query interval (>4s).
    std::thread::sleep(Duration::from_millis(3500));

    // Trigger a fresh multicast of the shared host A record so upstream's 1000ms rate limit
    // is active, then unregister A within 100ms and immediately re-register mixed-case SiblingB
    // (incrementing SiblingB's generation while keeping the same host).
    let _ = advertiser
        .register(&cfg_a)
        .expect("refresh shared host announcement");
    std::thread::sleep(Duration::from_millis(40));
    advertiser.unregister(&reg_a.fullname).expect("unregister A");
    let reg_b_2 = advertiser
        .register(&cfg_b_v2)
        .expect("re-register SiblingB during recovery window");
    assert_eq!(reg_b.fullname, reg_b_2.fullname);

    // Observe past goodbye + 1s expiry + +1150ms shared-host recovery tap.
    // On macOS, multicast delivery and timer jitter can push recovery slightly past 2.4s,
    // so observe at least 2.4s and wait up to 5s for `SiblingB` to be resolved again.
    rt.block_on(async {
        let min_observe_until = tokio::time::Instant::now() + Duration::from_millis(2400);
        let max_observe_until = tokio::time::Instant::now() + Duration::from_millis(5000);
        let mut b_present = true;
        while tokio::time::Instant::now() < min_observe_until
            || (!b_present && tokio::time::Instant::now() < max_observe_until)
        {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await {
                match ev.kind {
                    MdnsEventKind::Resolved
                        if ev
                            .service
                            .as_ref()
                            .is_some_and(|svc| svc.fullname == reg_b_2.fullname) =>
                    {
                        b_present = true;
                    },
                    MdnsEventKind::Removed if ev.fullname.as_deref() == Some(reg_b_2.fullname.as_str()) => {
                        b_present = false;
                    },
                    _ => {},
                }
            }
        }
        assert!(
            b_present,
            "SiblingB must remain resolved on long-lived browser after A unregister + B re-register"
        );
    });

    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve SiblingB after shared-host recovery");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == reg_b_2.fullname)
        .expect("SiblingB should remain discoverable");
    assert_eq!(svc.port, 49_992, "shared-host recovery must announce latest SiblingB config");

    // Control: unregistering SiblingB during a recovery window must NOT resurrect it.
    let reg_a2 = advertiser.register(&cfg_a).expect("re-register A");
    std::thread::sleep(Duration::from_millis(300));
    advertiser.unregister(&reg_a2.fullname).expect("unregister A2");
    std::thread::sleep(Duration::from_millis(80));
    advertiser
        .unregister(&reg_b_2.fullname)
        .expect("unregister SiblingB during recovery");
    std::thread::sleep(Duration::from_millis(1500));

    let after_final = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1000)))
        .expect("resolve after unregistering SiblingB");
    assert!(
        after_final.is_empty(),
        "unregistered SiblingB must not be resurrected by shared-host recovery: {after_final:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
}

#[test]
fn unicode_key_collision_rejected_without_overwriting_existing_service() {
    let service_type = test_service_type("ukc");
    let test_port = 5645;
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv1 = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create adv1");
    let mut adv2 = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create adv2");

    let reg_upper = adv1
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "École".to_owned(),
            port: 49_993,
            host_name: Some("ukc-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("adv1 registers École");

    let err = adv2
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "école".to_owned(),
            port: 49_994,
            host_name: Some("ukc-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect_err("adv2 registering Unicode-colliding `école` must fail with EINVAL");
    assert_eq!(err.code(), Some("EINVAL"));

    // Original service `École` at port 49993 must remain discoverable and un-overwritten.
    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve École after rejected Unicode collision");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == reg_upper.fullname)
        .expect("original École service must remain discoverable");
    assert_eq!(svc.port, 49_993);

    // Original advertiser can still unregister its own service cleanly.
    adv1.unregister(reg_upper.fullname)
        .expect("adv1 unregister École should succeed");

    // Control: pure ASCII case update (`AlphaCase` -> `alphacase`) still succeeds.
    let ascii_type = test_service_type("uka");
    let _ = adv1
        .register(MdnsRegisterConfig {
            service_type: ascii_type.clone(),
            instance_name: "AlphaCase".to_owned(),
            port: 49_995,
            host_name: Some("ukc-ascii-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register AlphaCase");
    let updated = adv1
        .register(MdnsRegisterConfig {
            service_type: ascii_type.clone(),
            instance_name: "alphacase".to_owned(),
            port: 49_996,
            host_name: Some("ukc-ascii-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("ASCII case-only update should succeed");
    assert_eq!(updated.port, 49_996);

    adv1.close();
    adv2.close();
    sys.locals.close_all();
}

#[test]
fn broadcast_explicit_address_rejected_with_einval() {
    let service_type = test_service_type("bca");
    let test_port = 5647;
    let daemon = DaemonHandle::bind_port(test_port).expect("bind daemon");
    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut advertiser = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    for addrs in [
        vec!["255.255.255.255".to_owned()],
        vec!["127.0.0.1".to_owned(), "255.255.255.255".to_owned()],
    ] {
        let cfg = MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "bcast-node".to_owned(),
            port: 49_997,
            host_name: Some("bcast-host.local.".to_owned()),
            addresses: Some(addrs.clone()),
            txt: None,
        };
        assert_eq!(daemon.register(&cfg).unwrap_err().code(), "EINVAL");
        assert_eq!(advertiser.register(cfg.clone()).unwrap_err().code(), Some("EINVAL"));
        assert_eq!(Mdns::register(cfg, sys.clone()).unwrap_err().code(), Some("EINVAL"));
    }
    assert!(!Mdns::has_local_advertiser(&sys));

    let valid = daemon
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "valid-bcast-guard".to_owned(),
            port: 49_998,
            host_name: Some("bcast-valid-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register valid explicit address service");

    let bad_update = daemon.register(&MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "valid-bcast-guard".to_owned(),
        port: 49_999,
        host_name: Some("bcast-valid-host.local.".to_owned()),
        addresses: Some(vec!["255.255.255.255".to_owned()]),
        txt: None,
    });
    assert_eq!(bad_update.unwrap_err().code(), "EINVAL");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1500)))
        .expect("resolve valid service after rejected broadcast update");
    let svc = discovered
        .iter()
        .find(|svc| svc.fullname == valid.fullname)
        .expect("valid service must remain discoverable after rejected broadcast update");
    assert_eq!(svc.port, 49_998);
    assert!(svc.addresses.iter().any(|a| a == "127.0.0.1"));

    advertiser.close();
    sys.locals.close_all();
    daemon.close();
}

#[test]
fn ascii_case_equivalent_update_preserves_original_spelling_and_cleans_up() {
    let service_type = test_service_type("acu");
    let test_port = 5649;
    let advertiser = DaemonHandle::bind_port(test_port).expect("bind advertiser");
    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let rt = new_current_thread_rt();

    let (mut rx, stop) = browser.browse_stream(&service_type).expect("browse");

    let reg_v1 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "PrinterAcu".to_owned(),
            port: 49_610,
            host_name: Some("acu-host-a.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register PrinterAcu");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw_v1 = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
                && svc.fullname == reg_v1.fullname
                && svc.port == 49_610
            {
                saw_v1 = true;
                break;
            }
        }
        assert!(saw_v1, "expected initial resolve for PrinterAcu");
    });

    // Re-register with ASCII-lowercased instance name and updated host + port.
    // Must reuse the original published spelling `PrinterAcu` so remote peers track one fullname.
    let reg_v2 = advertiser
        .register(&MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "printeracu".to_owned(),
            port: 49_611,
            host_name: Some("acu-host-b.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("update with ASCII-lowercased instance name");
    assert_eq!(reg_v2.fullname, reg_v1.fullname);
    assert_eq!(reg_v2.port, 49_611);
    assert_eq!(reg_v2.hostname, "acu-host-b.local.");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw_v2 = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && let Some(svc) = ev.service
            {
                assert_eq!(
                    svc.fullname, reg_v1.fullname,
                    "long-lived browser must track only the original spelling, saw unexpected `{}`",
                    svc.fullname
                );
                if svc.port == 49_611 && svc.hostname == "acu-host-b.local." {
                    saw_v2 = true;
                    break;
                }
            }
        }
        assert!(saw_v2, "expected browser to receive updated endpoint on original fullname");
    });

    // Unregister using the lowercase spelling; must cleanly remove the single published service
    // and leave zero orphaned old endpoints.
    advertiser
        .unregister(&format!("printeracu.{service_type}"))
        .expect("unregister updated service via lowercase spelling");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut saw_removed = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                && ev.kind == MdnsEventKind::Removed
                && ev.fullname.as_deref() == Some(reg_v1.fullname.as_str())
            {
                saw_removed = true;
                break;
            }
        }
        assert!(saw_removed, "expected Removed for original spelling after unregister");
    });

    let remaining = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(1200)))
        .expect("resolve after unregister");
    assert!(
        remaining.is_empty(),
        "no old or new endpoint should remain after unregister: {remaining:?}"
    );

    drop(stop);
    browser.close();
    advertiser.close();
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

#[cfg(debug_assertions)]
#[test]
fn unicode_collision_on_dead_daemon_rebuilds_cleanly() {
    let conflict_type = test_service_type("udc");
    let target_type = test_service_type("udt");
    let test_port = 5655;

    let peer = DaemonHandle::bind_port(test_port).expect("bind conflict peer");
    peer.register(&MdnsRegisterConfig {
        service_type: conflict_type.clone(),
        instance_name: "node (4294967295)".to_owned(),
        port: 49_628,
        host_name: Some("udc-peer.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register established conflict peer");
    std::thread::sleep(Duration::from_millis(1200));

    let sys = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv = MdnsAdvertiser::new_on_port(sys.clone(), test_port).expect("create advertiser");

    adv.register(MdnsRegisterConfig {
        service_type: target_type.clone(),
        instance_name: "École".to_owned(),
        port: 49_630,
        host_name: Some("udt-host.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("register École on live daemon");

    // Control: while daemon is alive, colliding `école` still fails with EINVAL.
    let live_err = adv
        .register(MdnsRegisterConfig {
            service_type: target_type.clone(),
            instance_name: "école".to_owned(),
            port: 49_631,
            host_name: Some("udt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect_err("live daemon must still reject Unicode collision with EINVAL");
    assert_eq!(live_err.code(), Some("EINVAL"));

    // Terminate the shared daemon via real probe conflict without probing `has_local_advertiser`.
    let _ = adv.register(MdnsRegisterConfig {
        service_type: conflict_type,
        instance_name: "node (4294967295)".to_owned(),
        port: 49_629,
        host_name: Some("udc-victim.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    });
    std::thread::sleep(Duration::from_millis(1500));

    // Directly registering `école` must detect the dead daemon, rebuild it, and succeed.
    let rebuilt = adv
        .register(MdnsRegisterConfig {
            service_type: target_type.clone(),
            instance_name: "école".to_owned(),
            port: 49_631,
            host_name: Some("udt-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("registering `école` after DaemonShutdown must rebuild daemon cleanly");

    let rt = new_current_thread_rt();
    let discovered = rt
        .block_on(resolve_once_on_port(&target_type, test_port, Duration::from_millis(1500)))
        .expect("resolve rebuilt `école` service");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == rebuilt.fullname && svc.port == 49_631),
        "expected rebuilt `école` service in {discovered:?}"
    );

    adv.close();
    sys.locals.close_all();
    peer.close();
}

#[test]
fn stop_browse_under_queue_pressure_retries_and_stops_refresh_queries() {
    let target_type = test_service_type("sbq");
    let keep_type = test_service_type("sbk");
    let test_port = 5657;
    let joined_v4_addrs = joined_v4_addrs_for_port(test_port);

    let short_fullname = format!("sbq-short-ttl.{target_type}");
    let short_pkt = build_v4_mdns_response(
        &target_type,
        &short_fullname,
        "sbq-short-host.local.",
        49_640,
        std::net::Ipv4Addr::LOCALHOST,
        2,
    );

    let mut browser = MdnsBrowser::bind_port(test_port).expect("bind browser");
    let (mut target_rx, _target_stop) = browser.browse_stream(&target_type).expect("browse target_type");
    let (mut keep_rx, keep_stop) = browser.browse_stream(&keep_type).expect("browse keep_type");

    // Feed `browser` a real 2s-TTL record via UDP multicast so if `StopBrowse` fails to reach
    // upstream `mdns-sd`, `browser` will emit a PTR/record refresh query within ~1.6s.
    let sender = std::thread::spawn({
        let joined_v4_addrs = joined_v4_addrs.clone();
        move || {
            let dest = (std::net::Ipv4Addr::new(224, 0, 0, 251), test_port);
            for _ in 0..3 {
                for v4_addr in &joined_v4_addrs {
                    if let Ok(sock) = std::net::UdpSocket::bind((*v4_addr, 0)) {
                        let _ = sock.set_multicast_loop_v4(true);
                        let _ = sock.send_to(&short_pkt, dest);
                    }
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        }
    });

    let rt = new_current_thread_rt();
    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), target_rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == short_fullname)
            {
                saw = true;
                break;
            }
        }
        assert!(saw, "expected target_rx to resolve short-TTL UDP service");
    });
    sender.join().expect("join short-TTL sender");

    // Saturate browser's 100-slot mdns-sd command queue with rapid browse registrations,
    // then immediately invoke `stop_browse(target_type)`.
    let mut pad_stops = Vec::new();
    for i in 0..180u16 {
        let pad_type = format!("_p{i:03}sbq._tcp.local.");
        match browser.browse_stream(&pad_type) {
            Ok((_rx, stop)) => pad_stops.push(stop),
            Err(_) => break,
        }
    }

    match browser.stop_browse(target_type.clone()) {
        Ok(()) => {},
        Err(err) => {
            assert_eq!(err.code(), Some("EIO"), "expected EIO on queue full, got {err:?}");
            let retry_deadline = Instant::now() + Duration::from_secs(3);
            loop {
                std::thread::sleep(Duration::from_millis(15));
                match browser.stop_browse(target_type.clone()) {
                    Ok(()) => break,
                    Err(retry_err) if retry_err.code() == Some("EIO") && Instant::now() < retry_deadline => {
                    },
                    Err(retry_err) => panic!("stop_browse retry failed unexpectedly: {retry_err:?}"),
                }
            }
        },
    }

    // Stop padding subscriptions and wait briefly for in-flight traffic from before stop_browse to settle.
    drop(pad_stops);
    std::thread::sleep(Duration::from_millis(300));

    // Attach a real peer responder on `target_type` and monitor whether `browser` transmits any
    // refresh or browse queries for `target_type` over the 2.4s window.
    let peer = ServiceDaemon::new_with_port(test_port).expect("start peer daemon");
    let monitor_rx = peer.monitor().expect("subscribe to peer daemon monitor");
    let responder_info =
        ServiceInfo::new(&target_type, "sbq-responder", "sbq-peer.local.", "127.0.0.1", 49_642, None)
            .expect("build peer ServiceInfo");
    peer.register(responder_info).expect("register peer responder");
    std::thread::sleep(Duration::from_millis(100));
    while monitor_rx.try_recv().is_ok() {}

    let observe_until = Instant::now() + Duration::from_millis(2400);
    let mut unexpected_responds = Vec::new();
    while Instant::now() < observe_until {
        if let Ok(mdns_sd::DaemonEvent::Respond(desc)) = monitor_rx.recv_timeout(Duration::from_millis(100)) {
            unexpected_responds.push(desc);
        }
    }
    assert!(
        unexpected_responds.is_empty(),
        "stopped subscription `{target_type}` must not trigger refresh-query responses: {unexpected_responds:?}"
    );

    // Sibling subscription `keep_type` on the same browser must continue resolving normally.
    let keep_adv = DaemonHandle::bind_port(test_port).expect("bind keep advertiser");
    let keep_reg = keep_adv
        .register(&MdnsRegisterConfig {
            service_type: keep_type,
            instance_name: "sbk-alive".to_owned(),
            port: 49_641,
            host_name: Some("sbk-host.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("register keep service");

    rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        let mut saw_keep = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(200), keep_rx.recv()).await
                && ev.kind == MdnsEventKind::Resolved
                && ev
                    .service
                    .as_ref()
                    .is_some_and(|svc| svc.fullname == keep_reg.fullname)
            {
                saw_keep = true;
                break;
            }
        }
        assert!(saw_keep, "sibling subscription `keep_type` must continue resolving");
    });

    drop(keep_stop);
    keep_adv.close();
    browser.close();
    if let Ok(rx) = peer.shutdown() {
        let _ = rx.recv_timeout(Duration::from_millis(500));
    }
}

#[test]
fn advertiser_after_locals_close_all_does_not_underflow_or_leak_daemon() {
    let service_type = test_service_type("lca");
    let test_port = 5659;
    let rt = new_current_thread_rt();

    // Scenario 1: adv1 registers -> sys.locals.close_all() -> drop(adv1) -> adv2 registers -> adv2.close().
    // Dropping stale adv1 must NOT underflow the new MdnsLocal's handle counter to usize::MAX,
    // so adv2.close() cleanly shuts down the underlying daemon and releases its UDP sockets.
    let sys1 = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut adv1 = MdnsAdvertiser::new_on_port(sys1.clone(), test_port).expect("create adv1");
    adv1.register(MdnsRegisterConfig {
        service_type: service_type.clone(),
        instance_name: "lca-1".to_owned(),
        port: 49_650,
        host_name: Some("lca-host-1.local.".to_owned()),
        addresses: Some(vec!["127.0.0.1".to_owned()]),
        txt: None,
    })
    .expect("adv1 register");

    sys1.locals.close_all();
    drop(adv1);

    let mut adv2 = MdnsAdvertiser::new_on_port(sys1.clone(), test_port).expect("create adv2");
    let reg2 = adv2
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-2".to_owned(),
            port: 49_651,
            host_name: Some("lca-host-2.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("adv2 register");
    adv2.close();

    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + Duration::from_secs(4);
        while linux_udp_port_is_bound(test_port) {
            assert!(
                Instant::now() < deadline,
                "UDP port {test_port} leaked after adv2.close() following close_all + stale adv1 drop"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let after_adv2 = rt
        .block_on(resolve_once_on_port(&service_type, test_port, Duration::from_millis(500)))
        .expect("resolve after adv2.close()");
    assert!(
        !after_adv2.iter().any(|svc| svc.fullname == reg2.fullname),
        "closed adv2 service should no longer be advertised: {after_adv2:?}"
    );
    sys1.locals.close_all();

    // Same Scenario 1 on MDNS_PORT verifying `Mdns::has_local_advertiser(&sys)` drops back to false.
    let sys_mdns = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut m_adv1 = MdnsAdvertiser::new(sys_mdns.clone()).expect("create MDNS_PORT adv1");
    m_adv1
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-m1".to_owned(),
            port: 49_652,
            host_name: Some("lca-m1.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("MDNS_PORT adv1 register");
    sys_mdns.locals.close_all();
    drop(m_adv1);

    let mut m_adv2 = MdnsAdvertiser::new(sys_mdns.clone()).expect("create MDNS_PORT adv2");
    m_adv2
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-m2".to_owned(),
            port: 49_653,
            host_name: Some("lca-m2.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("MDNS_PORT adv2 register");
    assert!(Mdns::has_local_advertiser(&sys_mdns));
    m_adv2.close();
    assert!(
        !Mdns::has_local_advertiser(&sys_mdns),
        "MDNS_PORT daemon must close cleanly on adv2.close() without handle-count underflow"
    );
    sys_mdns.locals.close_all();

    // Scenario 2: adv1 after sys.locals.close_all() must return EIO on register/unregister
    // and must NOT resurrect or leak a daemon in sys.locals.
    let sys2 = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut stale_adv = MdnsAdvertiser::new(sys2.clone()).expect("create stale_adv");
    let stale_reg = stale_adv
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-stale".to_owned(),
            port: 49_654,
            host_name: Some("lca-stale.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("stale_adv initial register");
    sys2.locals.close_all();

    let reg_after_close = stale_adv
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-stale-2".to_owned(),
            port: 49_655,
            host_name: Some("lca-stale.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect_err("register on stale advertiser after close_all must fail with EIO");
    assert_eq!(reg_after_close.code(), Some("EIO"));
    assert!(
        !Mdns::has_local_advertiser(&sys2),
        "stale advertiser register must not resurrect a VM daemon"
    );

    let unreg_after_close = stale_adv
        .unregister(stale_reg.fullname)
        .expect_err("unregister on stale advertiser after close_all must fail with EIO");
    assert_eq!(unreg_after_close.code(), Some("EIO"));
    assert!(!Mdns::has_local_advertiser(&sys2));
    drop(stale_adv);
    sys2.locals.close_all();

    // Scenario 3: adv1 -> close_all() -> adv2 registers -> drop(adv1) must NOT steal adv2's
    // handle count or close adv2's daemon; adv2 remains discoverable until adv2.close().
    let sys3 = System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default());
    let mut old_adv = MdnsAdvertiser::new_on_port(sys3.clone(), test_port).expect("create old_adv");
    old_adv
        .register(MdnsRegisterConfig {
            service_type: service_type.clone(),
            instance_name: "lca-old".to_owned(),
            port: 49_656,
            host_name: Some("lca-old.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("old_adv register");
    sys3.locals.close_all();

    let live_type = test_service_type("lcl");
    let mut new_adv = MdnsAdvertiser::new_on_port(sys3.clone(), test_port).expect("create new_adv");
    let new_reg = new_adv
        .register(MdnsRegisterConfig {
            service_type: live_type.clone(),
            instance_name: "lca-new-live".to_owned(),
            port: 49_657,
            host_name: Some("lca-new.local.".to_owned()),
            addresses: Some(vec!["127.0.0.1".to_owned()]),
            txt: None,
        })
        .expect("new_adv register");

    drop(old_adv);

    let discovered = rt
        .block_on(resolve_once_on_port(&live_type, test_port, Duration::from_millis(1500)))
        .expect("resolve new_adv service after dropping old_adv");
    assert!(
        discovered
            .iter()
            .any(|svc| svc.fullname == new_reg.fullname && svc.port == 49_657),
        "dropping old_adv from closed MdnsLocal must not disrupt new_adv: {discovered:?}"
    );

    new_adv.close();
    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + Duration::from_secs(4);
        while linux_udp_port_is_bound(test_port) {
            assert!(
                Instant::now() < deadline,
                "UDP port {test_port} should close cleanly after new_adv.close()"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    sys3.locals.close_all();
}

#[test]
fn mdns_browse_validates_service_type_before_binding_daemon() {
    // Part A: real QuickJS E2E verifying `Mdns.browse`, `Mdns.resolveOnce`, and `Mdns.register`
    // consistently return `EINVAL` for invalid service types under both unrestricted and
    // single-family (`[ff02::fb]:5353`) sandboxes without leaving background tasks active.
    let js = r#"
        import { mount, signal } from "nsh";
        import { element, insert } from "nsh:rt";
        import { Mdns } from "nsh-mdns";

        const status = signal("validating");

        async function run() {
          const invalidTypes = ["not-a-service", "_bad--name._tcp.local.", ""];
          for (const ty of invalidTypes) {
            let browseCode = "none";
            try {
              Mdns.browse(ty, () => {});
            } catch (err) {
              browseCode = err && err.code ? err.code : String(err);
            }
            if (browseCode !== "EINVAL") {
              status.set(`browse-mismatch-${browseCode}`);
              return;
            }

            let resolveCode = "none";
            try {
              await Mdns.resolveOnce(ty, 100);
            } catch (err) {
              resolveCode = err && err.code ? err.code : String(err);
            }
            if (resolveCode !== "EINVAL") {
              status.set(`resolve-mismatch-${resolveCode}`);
              return;
            }

            let regCode = "none";
            try {
              Mdns.register({ serviceType: ty, instanceName: "node", port: 8080 });
            } catch (err) {
              regCode = err && err.code ? err.code : String(err);
            }
            if (regCode !== "EINVAL") {
              status.set(`reg-mismatch-${regCode}`);
              return;
            }
          }
          status.set("validation-all-einval");
        }

        run();

        mount(() => {
          const el = element("text");
          insert(el, () => status());
          return el;
        });
    "#;

    // 1. Unrestricted sandbox
    let mut unrestricted_cfg =
        EngineConfig::new(nsh_engine::App::Js(nsh_engine::Bundle::source(js.to_owned())));
    unrestricted_cfg.ui_sets = vec![registry()];
    let mut app_unrestricted =
        nsh_testing::Headless::start(unrestricted_cfg).expect("start unrestricted Headless");
    app_unrestricted
        .wait_for("validation-all-einval")
        .expect("unrestricted Mdns.browse / resolveOnce / register must all return EINVAL");
    drop(app_unrestricted);

    // 2. Single-family (`[ff02::fb]:5353`) sandbox
    let mut v6_caps = Capabilities::default();
    v6_caps
        .network
        .sockets
        .push(SocketGrant::new("[ff02::fb]:5353").expect("valid IPv6 grant"));
    let mut v6_bundle = nsh_engine::Bundle::source(js.to_owned());
    v6_bundle.policy.declared = Some(v6_caps);
    let mut v6_cfg = EngineConfig::new(nsh_engine::App::Js(v6_bundle));
    v6_cfg.ui_sets = vec![registry()];
    let mut app_v6 = nsh_testing::Headless::start(v6_cfg).expect("start IPv6-only Headless");
    app_v6
        .wait_for("validation-all-einval")
        .expect("single-family Mdns.browse / resolveOnce / register must all return EINVAL");
    drop(app_v6);

    // Part B (Linux): when the sole authorized IPv6 socket on a dedicated port is exclusively
    // occupied by `[::1]:port` (which blocks `[::]:port` with `SO_REUSEPORT` on Linux),
    // invalid `service_type` still returns EINVAL before binding.
    #[cfg(target_os = "linux")]
    {
        let test_port = 5661;
        let rt = new_current_thread_rt();
        if let Ok(_blocker_v6) = std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, test_port)) {
            let invalid_err = rt
                .block_on(resolve_once_on_port_with_families(
                    "not-a-service",
                    test_port,
                    MdnsAddressFamilies::IPV6_ONLY,
                    Duration::from_millis(200),
                ))
                .expect_err("invalid service_type must fail with EINVAL before socket bind");
            assert_eq!(invalid_err.code(), "EINVAL");

            let valid_err = rt
                .block_on(resolve_once_on_port_with_families(
                    &test_service_type("vbk"),
                    test_port,
                    MdnsAddressFamilies::IPV6_ONLY,
                    Duration::from_millis(200),
                ))
                .expect_err("valid service_type with blocked IPv6 socket should reach bind and return EIO");
            assert_eq!(valid_err.code(), "EIO");
        }
    }
}
