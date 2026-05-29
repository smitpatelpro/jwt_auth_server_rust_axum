---
name: rust-file-organization
description: Rust source file organization conventions for Axum projects — type categorization, struct+impl grouping, and file naming
source: auto-skill
extracted_at: '2026-05-29T06:17:31.996Z'
---

# Rust Source File Organization for Axum Projects

## File Naming

Use `schema.rs` (not `models.rs`) when the file contains API request/response types. `models.rs` implies database models; if most content is schemas, `schema.rs` is more accurate.

## Type Categorization

Group types in files by purpose, in this order:

1. **DB Models** — derive `FromRow`, map directly to table rows
2. **API Schemas** — derive `Serialize`, used for responses
3. **Request DTOs** — derive `Deserialize` + `Validate`, used for inputs

Each group should have a `// --- Category ---` section header.

## Struct + Impl Grouping

Never leave an `impl` block orphaned at the bottom of the file. Place it immediately after the struct definition:

```rust
#[derive(Debug, FromRow)]
pub struct User {
    pub id: uuid::Uuid,
    pub email: String,
    // ...
}

impl User {
    pub fn hash_password(password: &str) -> Result<String, ()> {
        bcrypt::hash(password, DEFAULT_COST).map_err(|_| ())
    }
}
```

## Type-Specific Helpers

Move helper functions into `impl Type` as associated functions when they are conceptually tied to that type:

```rust
// Before (free function):
pub fn hash_password(password: &str) -> Result<String, ()> { ... }

// After (associated function):
impl User {
    pub fn hash_password(password: &str) -> Result<String, ()> { ... }
}
```

Do NOT move helpers into `impl` if they are generic utilities not specific to the type.

## Renaming Module Files

When renaming a module (e.g., `models.rs` → `schema.rs`):

1. Rename the file: `mv src/old.rs src/new.rs`
2. Update `mod` declaration in `main.rs`
3. Update all `use crate::old::...` imports across the codebase
4. Run `cargo check` to catch stale references
