use super::*;
use std::net::IpAddr;

fn fixture() -> (tempfile::TempDir, Store, Fake) {
    let (dir, db, fake) = setup();
    nfqws2_awg_profile::edit_document(&db, |d| {
        d["routing"]["domain_source"] = json!("dnsproxy");
        d["routing"]["killswitch"] = json!(true);
        d["servers"][0]["config"]["routing"]["zones"] = json!([
            {"name":"test","enabled":true,"route":"tunnel","domains":["*.test.example"],"ips":["203.0.113.0/24"]}
        ]);
        Ok(())
    }).unwrap();
    fake.0.lock().unwrap().local = "2: br0 inet 192.168.1.1/24 scope global".into();
    (dir, db, fake)
}

/// Test that a zone with only DNS source and a saved member in the journal
/// produces a flow on the tunnel interface.
#[test]
fn dns_zone_with_saved_member_produces_flow() {
    let (_tmp, db, f) = fixture();
    let now = nfqws2_awg_profile::now();

    // Apply and Commit to create initial state
    action(&db, &f, Operation::Apply, now).unwrap();
    action(&db, &f, Operation::Commit, now).unwrap();

    // Learn a member via DNS
    let revision = observation(&db).unwrap().unwrap().revision;
    let learned_ip: IpAddr = "203.0.113.55".parse().unwrap();
    learn_answer(
        &db,
        &f,
        Answer {
            revision,
            zone: 0,
            addresses: &[learned_ip],
            ttl: 300,
            qtype: 1,
        },
        peer,
        || Ok(()),
    )
    .unwrap();

    // Verify the member was saved
    let journal = Journal::read(&db).unwrap();
    let members = &journal.installed.learned.as_ref().unwrap().members;
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].ip, learned_ip);
    assert_eq!(members[0].zone, 0);

    // Now simulate a Recover (which rebuilds the plan with learned members)
    // The plan should include the learned member
    action(&db, &f, Operation::Recover, now).unwrap();

    // Verify flow goes to tunnel interface
    let forward = |src, dst| f.0.lock().unwrap().forward(src, dst).to_owned();
    assert_eq!(forward("192.168.1.50", "203.0.113.55"), "awg0");
}

/// Test that Apply then Commit with unchanged policy and non-empty learned.members passes.
/// The learn happens during the trial period between Apply and Commit.
#[test]
fn apply_then_commit_with_learned_members_succeeds() {
    let (_tmp, db, f) = fixture();
    let now = nfqws2_awg_profile::now();

    // Apply to create initial state (starts trial period)
    action(&db, &f, Operation::Apply, now).unwrap();

    // Learn a member via DNS during trial period
    let revision = observation(&db).unwrap().unwrap().revision;
    let learned_ip: IpAddr = "203.0.113.55".parse().unwrap();
    learn_answer(
        &db,
        &f,
        Answer {
            revision,
            zone: 0,
            addresses: &[learned_ip],
            ttl: 300,
            qtype: 1,
        },
        peer,
        || Ok(()),
    )
    .unwrap();

    // Now Commit with unchanged policy and non-empty learned.members - should NOT fail with "saved policy changed"
    action(&db, &f, Operation::Commit, now).unwrap();

    // Verify the learned member is still present
    let journal = Journal::read(&db).unwrap();
    let members = &journal.committed.learned.as_ref().unwrap().members;
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].ip, learned_ip);
    assert_eq!(members[0].zone, 0);
}

/// Test that saved_members normalizes the `active` flag before comparing policies.
/// compile_effective sets active=false before saving, but sources::current returns
/// a routing with active=true. The identity check must ignore this runtime flag.
#[test]
fn saved_members_ignores_active_flag_in_identity_check() {
    let (_tmp, db, f) = fixture();
    let now = nfqws2_awg_profile::now();

    // Apply and Commit to create initial state with learned member
    action(&db, &f, Operation::Apply, now).unwrap();
    action(&db, &f, Operation::Commit, now).unwrap();

    let revision = observation(&db).unwrap().unwrap().revision;
    let learned_ip: IpAddr = "203.0.113.55".parse().unwrap();
    learn_answer(
        &db,
        &f,
        Answer {
            revision,
            zone: 0,
            addresses: &[learned_ip],
            ttl: 300,
            qtype: 1,
        },
        peer,
        || Ok(()),
    )
    .unwrap();

    // Verify the member was saved
    let journal = Journal::read(&db).unwrap();
    assert_eq!(journal.installed.learned.as_ref().unwrap().members.len(), 1);

    // Now call saved_members directly with a routing that has active=true
    // (simulating what sources::current returns). The helper must normalize
    // both sides to active=false and still find the member.
    let routing = crate::sources::current(&db, &nfqws2_awg_profile::read(&db).unwrap()).unwrap();
    assert!(routing.active, "sources::current should have active=true");

    let members = super::learning::saved_members(&db, &routing).unwrap();
    assert_eq!(
        members.len(),
        1,
        "saved_members should return member despite active flag mismatch"
    );
    assert_eq!(members[0].ip, learned_ip);
    assert_eq!(members[0].zone, 0);
}

/// `zone_names` reports only the plain domains of enabled tunnel zones while
/// the policy asks the panel to resolve them itself.
#[test]
fn zone_names_lists_plain_tunnel_domains_only_in_resolve_mode() {
    let (_tmp, db, _f) = fixture();
    assert!(
        zone_names(&db).unwrap().is_empty(),
        "dnsproxy mode leaves resolution to the proxy"
    );
    nfqws2_awg_profile::edit_document(&db, |d| {
        d["routing"]["domain_source"] = json!("resolve");
        d["servers"][0]["config"]["routing"]["zones"] = json!([
            {"name":"names","enabled":true,"route":"tunnel",
             "domains":["chatgpt.com","FULL:openai.com","*.wild.example","203.0.113.0/24"]},
            {"name":"off","enabled":false,"route":"tunnel","domains":["off.example"]},
            {"name":"direct","enabled":true,"route":"direct","domains":["direct.example"]}
        ]);
        Ok(())
    })
    .unwrap();
    let names: Vec<String> = zone_names(&db)
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(names, ["chatgpt.com", "openai.com"]);
}

/// An answer the panel resolved itself ends up in the zone's destinations.
#[test]
fn self_resolved_zone_name_becomes_a_route() {
    let (_tmp, db, f) = fixture();
    let now = nfqws2_awg_profile::now();
    action(&db, &f, Operation::Apply, now).unwrap();
    action(&db, &f, Operation::Commit, now).unwrap();

    let resolved: IpAddr = "198.51.100.7".parse().unwrap();
    learn_zone_answers(
        &db,
        &f,
        &[ZoneAnswer {
            name: "host.test.example",
            addresses: &[resolved],
            ttl: 300,
            qtype: 1,
        }],
        peer,
        || Ok(()),
    )
    .unwrap();

    let journal = Journal::read(&db).unwrap();
    let members = &journal.installed.learned.as_ref().unwrap().members;
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].ip, resolved);

    action(&db, &f, Operation::Recover, now).unwrap();
    let forward = |src, dst| f.0.lock().unwrap().forward(src, dst).to_owned();
    assert_eq!(forward("192.168.1.50", "198.51.100.7"), "awg0");
}
