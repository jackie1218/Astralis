//! Headless Servo Web-Spec Conformance & Astralis Integration Test Suite.
//!
//! Because `ServoBuilder::build()` initializes process-global SpiderMonkey state
//! (`script::init()`), each integration test binary under `tests/` (`spec_*.rs`
//! and `*_compliance.rs`) boots a single headless [`SpecHarness`] and runs all
//! test cases in its domain through [`SpecSuiteRunner`]. Running
//! `cargo test -p astralis-web-tests` executes all domain binaries in parallel
//! OS processes with full isolation.

pub mod harness;
pub mod server;

pub use harness::{
    SpecHarness, SpecSuiteRunner, TestWebViewDelegate, WebResourceInterceptor, WebViewOptions,
    assert_approx_eq,
};
pub use server::{DynamicRoute, TestServer};
