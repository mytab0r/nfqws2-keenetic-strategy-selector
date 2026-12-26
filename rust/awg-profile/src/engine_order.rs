//! Порядок движков AWG в общих настройках профиля.
use super::{edit_document, invalid};
use nfqws2_store::Store;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io;

/// Допустимые имена движков в `engine_order`.
pub const ENGINE_FIRMWARE: &str = "firmware";
pub const ENGINE_AWGTUN: &str = "awgtun";
pub const ENGINE_GO: &str = "amneziawg-go";

const VALID: [&str; 3] = [ENGINE_FIRMWARE, ENGINE_AWGTUN, ENGINE_GO];

#[derive(Deserialize)]
pub struct EngineOrderUpdate {
    pub engine_order: Vec<String>,
}

fn valid_order(values: &[String]) -> bool {
    !values.is_empty()
        && values.iter().all(|name| VALID.contains(&name.as_str()))
        && values
            .iter()
            .enumerate()
            .all(|(i, name)| !values[..i].contains(name))
}

/// Значение `engine_order` из документа или `None`, если поле не сохранено
/// или повреждено.
pub fn engine_order_value(raw: &Value) -> Option<Vec<String>> {
    let values: Vec<String> = raw
        .as_array()?
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    valid_order(&values).then_some(values)
}

/// Порядок движков для документа с учётом default по установленному движку.
pub fn engine_order_with_default(raw: &Value, legacy_go: bool) -> Vec<String> {
    let raw = raw.get("engine_order").unwrap_or(raw);
    engine_order_value(raw).unwrap_or_else(|| {
        let mut order = vec![ENGINE_FIRMWARE.to_string(), ENGINE_AWGTUN.to_string()];
        if legacy_go {
            order.push(ENGINE_GO.to_string());
        }
        order
    })
}

/// Валидация поля при сохранении/загрузке документа.
pub fn validate_engine_order(raw: &Value) -> io::Result<()> {
    let Some(value) = raw.get("engine_order") else {
        return Ok(());
    };
    engine_order_value(value)
        .map(|_| ())
        .ok_or_else(|| invalid("недопустимый порядок движков AWG"))
}

pub fn save_engine_order(db: &Store, update: EngineOrderUpdate) -> io::Result<()> {
    if !valid_order(&update.engine_order) {
        return Err(invalid(
            "engine_order: нужен непустой список уникальных движков firmware/awgtun/amneziawg-go",
        ));
    }
    edit_document(db, |doc| {
        doc["engine_order"] = json!(update.engine_order);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_defaults_and_validation() {
        assert_eq!(
            engine_order_with_default(&json!({}), false),
            vec!["firmware", "awgtun"]
        );
        assert_eq!(
            engine_order_with_default(&json!({}), true),
            vec!["firmware", "awgtun", "amneziawg-go"]
        );
        assert_eq!(
            engine_order_with_default(&json!({"engine_order": ["awgtun", "firmware"]}), true),
            vec!["awgtun", "firmware"]
        );
        assert!(validate_engine_order(&json!({"engine_order": ["firmware", "firmware"]})).is_err());
        assert!(validate_engine_order(&json!({"engine_order": []})).is_err());
        assert!(validate_engine_order(&json!({"engine_order": ["unknown"]})).is_err());
    }

    #[test]
    fn save_rejects_invalid_and_persists_valid_order() {
        let dir = tempfile::tempdir().unwrap();
        let db = Store::open(dir.path()).unwrap();
        assert!(save_engine_order(
            &db,
            EngineOrderUpdate {
                engine_order: vec!["firmware".into(), "amneziawg-go".into()],
            }
        )
        .is_ok());
        let doc = crate::read(&db).unwrap();
        assert_eq!(
            doc["engine_order"],
            json!(["firmware", "amneziawg-go"]),
            "{doc}"
        );
    }
}
