//! Small FFI wrapper modules. Every `unsafe` block in Celador lives in this
//! folder, and each one carries a SAFETY comment. Everything outside `ffi`
//! is safe Rust.

pub mod alloc;
pub mod cs;
pub mod kq;
pub mod launch;
pub mod listen;
pub mod net;
pub mod notify;
pub mod power;
pub mod proc;
pub mod sock;
pub mod sys;
