//! Pure domain model and deterministic `decide_*` rules for the modular FCIS example.
//!
//! Zero I/O, zero SQL/Axum/HTTP runtime calls: every invariant is expressed as pure types and
//! functions operating on loaded facts + explicit [`EpochMs`] timestamps.

use serde::{Deserialize, Serialize};
use svrkit::core::{EpochMs, ValidationErrors, define_id_type};
use svrkit::prelude::*;

define_id_type!(
    /// Validated strong identifier for an item.
    pub ItemId,
    ItemTag
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub id: ItemId,
    pub title: String,
    pub version: u64,
    pub created_at: EpochMs,
    pub updated_at: EpochMs,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateItemRequest {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateItemCommand {
    pub id: ItemId,
    pub title: String,
}

impl TryFrom<CreateItemRequest> for CreateItemCommand {
    type Error = ApplicationError;

    fn try_from(raw: CreateItemRequest) -> Result<Self, Self::Error> {
        let mut errors = ValidationErrors::new();
        let id = match ItemId::parse(&raw.id) {
            Ok(id) => Some(id),
            Err(err) => {
                errors.push("id", err.to_string());
                None
            }
        };
        let title = raw.title.trim().to_owned();
        if title.is_empty() || title.len() > 120 {
            errors.push("title", "must be 1..=120 non-whitespace characters");
        }
        errors.finish()?;
        let id = id.ok_or_else(|| {
            ApplicationError::internal("INTERNAL_ERROR", "validated item id missing")
        })?;
        Ok(Self { id, title })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameItemRequest {
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameItemCommand {
    pub title: String,
}

impl TryFrom<RenameItemRequest> for RenameItemCommand {
    type Error = ApplicationError;

    fn try_from(raw: RenameItemRequest) -> Result<Self, Self::Error> {
        let mut errors = ValidationErrors::new();
        let title = raw.title.trim().to_owned();
        if title.is_empty() || title.len() > 120 {
            errors.push("title", "must be 1..=120 non-whitespace characters");
        }
        errors.finish()?;
        Ok(Self { title })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCursor {
    pub created_at_ms: i64,
    pub id: String,
}

/// Pure decision for creating an item: rejects duplicate IDs with `ITEM_ALREADY_EXISTS` conflict.
pub fn decide_create(
    cmd: &CreateItemCommand,
    existing: Option<&Item>,
    now: EpochMs,
) -> Result<Item, ApplicationError> {
    if existing.is_some() {
        return Err(
            ApplicationError::conflict("ITEM_ALREADY_EXISTS", "Item already exists")
                .with_detail(format!("item `{}` already exists", cmd.id)),
        );
    }
    Ok(Item {
        id: cmd.id.clone(),
        title: cmd.title.clone(),
        version: 1,
        created_at: now,
        updated_at: now,
    })
}

/// Pure decision for optimistic-locked rename: checks existence (`NotFound`) and expected version
/// (`PreconditionFailed`) before producing the next versioned state.
pub fn decide_rename(
    existing: Option<&Item>,
    expected_version: u64,
    cmd: &RenameItemCommand,
    now: EpochMs,
) -> Result<Item, ApplicationError> {
    let Some(current) = existing else {
        return Err(ApplicationError::not_found(
            "ITEM_NOT_FOUND",
            "Item not found",
        ));
    };
    if current.version != expected_version {
        return Err(ApplicationError::precondition_failed(
            "VERSION_CONFLICT",
            "Item version mismatch",
        )
        .with_detail(format!(
            "expected version {expected_version}, current version is {}",
            current.version
        )));
    }
    Ok(Item {
        id: current.id.clone(),
        title: cmd.title.clone(),
        version: current.version.saturating_add(1),
        created_at: current.created_at,
        updated_at: now,
    })
}

#[cfg(test)]
mod tests {
    use svrkit::core::ErrorKind;

    use super::*;

    #[test]
    fn pure_decide_create_and_rename_enforce_validation_and_optimistic_lock() {
        let bad = CreateItemCommand::try_from(CreateItemRequest {
            id: "   ".into(),
            title: "".into(),
        })
        .expect_err("invalid fields");
        assert_eq!(bad.kind(), ErrorKind::Validation);
        assert_eq!(bad.invalid_parameters().len(), 2);

        let cmd = CreateItemCommand::try_from(CreateItemRequest {
            id: " item-1 ".into(),
            title: " Initial ".into(),
        })
        .expect("valid create");
        let created = decide_create(&cmd, None, EpochMs::from_millis(1_000)).expect("created");
        assert_eq!(created.version, 1);
        assert_eq!(created.title, "Initial");

        let dup =
            decide_create(&cmd, Some(&created), EpochMs::from_millis(2_000)).expect_err("dup");
        assert_eq!(dup.kind(), ErrorKind::Conflict);

        let rename = RenameItemCommand::try_from(RenameItemRequest {
            title: "Updated".into(),
        })
        .expect("valid rename");
        let stale = decide_rename(Some(&created), 99, &rename, EpochMs::from_millis(3_000))
            .expect_err("stale");
        assert_eq!(stale.kind(), ErrorKind::PreconditionFailed);

        let updated =
            decide_rename(Some(&created), 1, &rename, EpochMs::from_millis(3_000)).expect("ok");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.title, "Updated");
    }
}
