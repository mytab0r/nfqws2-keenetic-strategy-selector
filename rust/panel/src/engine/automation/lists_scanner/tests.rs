use super::super::FILE;
use super::*;
use nfqws2_config::{Config, Resolver};
use nfqws2_store::Store;
use serde_json::json;

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let db = Store::open(&dir.path().join("data")).unwrap();
    (dir, db)
}
fn config(root: &std::path::Path) -> Config {
    let mut cfg = Config::from_resolver(&Resolver::new_at(root));
    cfg.data_dir = root.to_string_lossy().into_owned();
    cfg.nfqws2_conf = root.join("nfqws2.conf").to_string_lossy().into_owned();
    cfg
}
fn domains(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}
fn manual(id: &str, entries: &[&str]) -> Service {
    Service {
        id: id.into(),
        name: id.into(),
        enabled: true,
        groups: vec![Group {
            id: "g".into(),
            name: "g".into(),
            kind: "domains".into(),
            entries: domains(entries),
            strategy: STRATEGY.into(),
        }],
    }
}
const STRATEGY: &str =
    "--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello --lua-desync=multisplit:pos=1";

#[test]
fn the_category_list_is_created_once_and_the_run_carries_its_id() {
    let (_dir, db) = store();
    let first = ensure_list(&db, "geosite:cat", vec!["a.test".into(), "b.test".into()]).unwrap();
    assert_eq!(first.name, "geosite:cat");
    assert_eq!(
        first.domains.as_deref(),
        Some(&["a.test".to_string(), "b.test".to_string()][..])
    );
    let again = ensure_list(&db, "geosite:cat", vec!["b.test".into(), "c.test".into()]).unwrap();
    assert_eq!(again.id, first.id);
    assert_eq!(again.domains.as_deref().unwrap().len(), 3);
    let config = Config::default();
    let request = run_request(&first, vec![], config.clone());
    assert_eq!(request["list_id"], first.id);
    assert_eq!(request["list_name"], "geosite:cat");
    assert_eq!(request["targets"], json!(["a.test", "b.test"]));
    // A long list is trimmed to what a single matrix run can measure.
    let many: Vec<String> = (0..RUN_TARGETS + 10)
        .map(|i| format!("d{i}.test"))
        .collect();
    let long = ensure_list(&db, "geosite:many", many).unwrap();
    assert_eq!(
        run_request(&long, vec![], config)["targets"]
            .as_array()
            .unwrap()
            .len(),
        RUN_TARGETS
    );
}

#[test]
fn the_service_id_is_a_stable_portable_name_of_the_category() {
    assert_eq!(service_id("YouTube-Ads"), "youtube-ads");
    assert_eq!(service_id("  !! "), "geo");
    assert!(service_id(&"a".repeat(300)).len() <= 64);
}

#[test]
fn the_category_service_is_rewritten_in_place_and_manual_services_are_left_alone() {
    let mut doc = Document {
        services: vec![
            manual(&service_id("cat"), &["manual.test"]),
            manual("other", &[]),
        ],
        restart_required: false,
    };
    // A manual service that happens to own the scanner ID is left alone.
    assert!(!upsert(
        &mut doc,
        &category_service("cat", &domains(&["a.test"]), STRATEGY)
    ));
    assert_eq!(doc.services.len(), 2);
    assert_eq!(doc.services[0].groups[0].entries, ["manual.test"]);

    assert!(upsert(
        &mut doc,
        &category_service("fresh", &domains(&["a.test"]), STRATEGY)
    ));
    assert!(!upsert(
        &mut doc,
        &category_service("fresh", &domains(&["a.test"]), STRATEGY)
    ));
    assert!(upsert(
        &mut doc,
        &category_service("fresh", &domains(&["a.test", "b.test"]), STRATEGY)
    ));
    assert_eq!(doc.services.len(), 3);
    assert_eq!(doc.services[2].groups.len(), 1);
    assert_eq!(doc.services[2].groups[0].entries, ["a.test", "b.test"]);
    assert!(upsert(
        &mut doc,
        &category_service("other-name", &domains(&["c.test"]), STRATEGY)
    ));
    assert_eq!(doc.services.len(), 4);
}

#[test]
fn a_zone_conflict_is_rejected_without_touching_other_services() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("nfqws2.conf"),
        b"NFQWS_BASE_ARGS=\"--lua-init=@/admin/config.lua\"\n",
    )
    .unwrap();
    let cfg = config(root);
    let manual_service = manual("manual", &["example.test"]);
    assert!(save_services(&cfg, vec![manual_service.clone()]).unwrap());
    assert!(apply(
        &cfg,
        &category_service("cat", &domains(&["a.example.test"]), STRATEGY)
    )
    .is_err());
    let (doc, _) = read_document(&cfg).unwrap();
    assert_eq!(doc.services.len(), 1);
    assert_eq!(doc.services[0].id, manual_service.id);
    // A disjoint category is still saved and reported as needing a restart.
    assert!(apply(
        &cfg,
        &category_service("cat", &domains(&["a.example.org"]), STRATEGY)
    )
    .unwrap());
    let (doc, _) = read_document(&cfg).unwrap();
    assert_eq!(doc.services.len(), 2);
}

#[test]
fn the_scanner_is_off_by_default() {
    let flag: super::super::Config = serde_json::from_value(json!({"mode":"on"})).unwrap();
    assert!(!flag.lists_scanner);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("nfqws2.conf"), b"NFQWS_BASE_ARGS=\"x\"\n").unwrap();
    let s = crate::http::AppState::open(config(root), root, true).unwrap();
    let view = super::super::view(&s).unwrap();
    assert_eq!(view["lists_scanner"]["enabled"], false);
    s.store
        .transaction(|tx| tx.save(FILE, &json!({"lists_scanner":true})))
        .unwrap();
    assert_eq!(
        super::super::view(&s).unwrap()["lists_scanner"]["enabled"],
        true
    );
}
