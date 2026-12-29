//! Headless Servo Web-Spec Conformance & Astralis Integration Test Suite.
//!
//! Because `ServoBuilder::build()` initializes process-global SpiderMonkey state
//! (`script::init()`), the unified integration test binary (`tests/web_spec_suites.rs`)
//! boots a single headless [`SpecHarness`] and executes all 14 domain suites under
//! `tests/suites/` sequentially with fresh [`WebView`] instances through
//! [`SpecSuiteRunner`]. Running `cargo test --release -p astralis-web-tests` links
//! Servo once and verifies every domain suite.

pub mod harness;
pub mod server;

pub use harness::{
    SpecHarness, SpecSuiteRunner, TestWebViewDelegate, WebResourceInterceptor, WebViewOptions,
    assert_approx_eq,
};
pub use server::{DynamicRoute, TestServer};
