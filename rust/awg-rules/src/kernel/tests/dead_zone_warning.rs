use super::*;

fn apply_with_branch(
    db: &Store,
    run: &Fake,
    now: u64,
    mut dead: impl FnMut(&Value, &str) -> io::Result<LivePeer>,
) -> Result<(), io::Error> {
    nfqws2_awg_profile::edit_document(db, |doc| {
        doc["routing_revision"] = json!(2);
        let rows = doc["servers"].as_array_mut().unwrap();
        let mut branch = rows[0].clone();
        branch["id"] = json!("branch");
        branch["config"]["client_iface"] = json!("awg1");
        branch["config"]["routing"]["zones"] =
            json!([{"name":"office","enabled":true,"ips":["198.51.100.0/24"]}]);
        rows.push(branch);
        Ok(())
    })?;
    operate_at(db, run, Operation::Apply, now, &mut dead)?;
    operate_at(db, run, Operation::Commit, now, &mut dead)
}

fn dead_peers() -> impl FnMut(&Value, &str) -> io::Result<LivePeer> {
    |_: &Value, iface: &str| {
        if iface == "awg1" {
            Err(dead_awg1())
        } else {
            peer(&Value::Null, "awg0")
        }
    }
}

fn dead_awg1() -> io::Error {
    io::Error::other("интерфейс awg1 не запущен (нет UAPI-сокета)")
}

// A skipped zone must keep its warning through recovery cycles, repeated
// inspections and a kernel inventory check that does not match the plan.
#[test]
fn dead_zone_warning_survives_refresh_recover_and_inspect() {
    let (_tmp, db, f) = setup();
    apply_with_branch(&db, &f, 10, dead_peers()).unwrap();
    let mut down = dead_peers();
    let inspecting = inspect(&db, &f).unwrap();
    assert_eq!(
        inspecting.warning.as_deref(),
        Some("пропущены зоны с недоступным туннелем: awg1")
    );
    let peers = &mut down;
    for now in [40, 50] {
        operate_at(&db, &f, Operation::Recover, now, &mut *peers).unwrap();
        assert_eq!(inspect(&db, &f).unwrap().warning, inspecting.warning);
    }
    operate_at(&db, &f, Operation::Refresh, 60, peers).unwrap();
    assert_eq!(inspect(&db, &f).unwrap().warning, inspecting.warning);
    {
        let mut fw = f.0.lock().unwrap();
        fw.boot = "34343434-3434-3434-3434-343434343434".into(); // reboot diverged from the journal
    }
    let diverged = inspect(&db, &f).unwrap();
    assert!(!diverged.active);
    assert_eq!(diverged.warning, inspecting.warning);
}

// An apply that skipped a zone and a later recover that no longer skips it must
// reach the same routes; the warning then belongs to the kernel, not the cache.
#[test]
fn dead_zone_warning_is_recomputed_by_a_later_recover() {
    let (_tmp, db, f) = setup();
    apply_with_branch(&db, &f, 10, dead_peers()).unwrap();
    // During Recover the tunnel is back up - use both_peers which returns live for both awg0 and awg1
    fn live_peers(_: &Value, iface: &str) -> io::Result<LivePeer> {
        assert!(matches!(iface, "awg0" | "awg1"));
        Ok(LivePeer {
            ipv6_reachable: true,
            nested_mtu: None,
            prefer_ordinary: false,
            nested_transport: None,
            direct_backup: None,
            endpoint_predecessor: None,
            fresh_bound_ipv6_probe: None,
            active_replacement_peer: None,
            socket_mark: 0,
            endpoint: "192.0.2.10:443".parse().unwrap(),
            allowed: vec!["0.0.0.0/0".into()],
        })
    }
    operate_at(&db, &f, Operation::Recover, 40, live_peers).unwrap();
    let status = inspect(&db, &f).unwrap();
    assert!(status.active && status.ready, "{status:?}");
    // Warning should be cleared since the tunnel recovered
    assert_eq!(status.warning, None);
    assert_eq!(
        f.0.lock().unwrap().forward("192.168.1.42", "198.51.100.1"),
        "awg1"
    );
}

// An enabled dynamic zone without learned/static destinations contributes no
// routes; its unavailable tunnel must not create a permanent dead-zone warning.
#[test]
fn empty_dynamic_zone_does_not_warn_about_dead_tunnel() {
    let (_tmp, db, f) = setup();
    nfqws2_awg_profile::edit_document(&db, |doc| {
        doc["routing_revision"] = json!(2);
        let rows = doc["servers"].as_array_mut().unwrap();
        let mut branch = rows[0].clone();
        branch["id"] = json!("branch");
        branch["config"]["client_iface"] = json!("awg1");
        branch["config"]["routing"]["zones"] = json!([{
            "name":"empty-dynamic",
            "enabled":true,
            "domains":["example.com"],
            "include_subdomains":true,
            "mode":"include",
            "route":"tunnel",
            "ips":[]
        }]);
        rows.push(branch);
        Ok(())
    })
    .unwrap();
    for op in [Operation::Apply, Operation::Commit] {
        operate_at(&db, &f, op, 10, dead_peers()).unwrap();
    }
    let status = inspect(&db, &f).unwrap();
    assert_eq!(status.warning, None);
    assert_eq!(
        f.0.lock().unwrap().forward("192.168.1.42", "203.0.113.7"),
        "awg0"
    );
}
