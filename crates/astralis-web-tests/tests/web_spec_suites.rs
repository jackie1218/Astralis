//! Unified headless Servo Web-Spec Conformance & Astralis Integration Test Binary.
//!
//! Consolidates all 16 conformance and regression suites into a single integration
//! test executable sharing one [`SpecHarness`] instance. This satisfies Servo's
//! process-global SpiderMonkey initialization invariant (`script::init()`) while
//! reducing release ThinLTO link overhead from 16 full Servo links down to 1.

mod suites;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use astralis_extensions::ExtensionRegistry;
use astralis_web_tests::SpecHarness;
use servo::protocol_handler::ProtocolRegistry;

use suites::spec_astralis_features::ChromeExtensionProtocolHandler;

#[test]
fn all_web_spec_suites() {
    let ext_registry = Arc::new(ExtensionRegistry::new());
    let mut protocol_registry = ProtocolRegistry::default();
    let _ = protocol_registry.register(
        "chrome-extension",
        ChromeExtensionProtocolHandler {
            registry: ext_registry.clone(),
        },
    );

    let harness = SpecHarness::new_with_protocol_registry(protocol_registry);

    let filter: Option<Vec<String>> = std::env::var("ASTRALIS_WEB_SUITES")
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());

    let should_run = |name: &str| -> bool {
        match &filter {
            None => true,
            Some(patterns) => {
                let lower = name.to_ascii_lowercase();
                patterns.iter().any(|p| lower.contains(p))
            },
        }
    };

    type SuiteFn<'a> = (&'static str, Box<dyn FnOnce(&SpecHarness) + 'a>);
    let suites: Vec<SuiteFn<'_>> = vec![
        ("spec_html_dom", Box::new(suites::spec_html_dom::run)),
        ("spec_css_layout", Box::new(suites::spec_css_layout::run)),
        (
            "spec_ecmascript_platform",
            Box::new(suites::spec_ecmascript_platform::run),
        ),
        (
            "spec_network_storage",
            Box::new(suites::spec_network_storage::run),
        ),
        (
            "spec_graphics_events_observers",
            Box::new(suites::spec_graphics_events_observers::run),
        ),
        (
            "spec_crypto_security",
            Box::new(suites::spec_crypto_security::run),
        ),
        ("css_compliance", Box::new(suites::css_compliance::run)),
        ("html5_compliance", Box::new(suites::html5_compliance::run)),
        ("wasm_compliance", Box::new(suites::wasm_compliance::run)),
        ("webgl_compliance", Box::new(suites::webgl_compliance::run)),
        ("webgpu_compliance", Box::new(suites::webgpu_compliance::run)),
        (
            "browser_features_compliance",
            Box::new(suites::browser_features_compliance::run),
        ),
        (
            "v0111_regressions",
            Box::new(suites::v0111_regressions::run),
        ),
        (
            "v0113_regressions",
            Box::new(suites::v0113_regressions::run),
        ),
        (
            "v0114_regressions",
            Box::new(suites::v0114_regressions::run),
        ),
        (
            "v0115_regressions",
            Box::new(suites::v0115_regressions::run),
        ),
        (
            "v0116_regressions",
            Box::new(suites::v0116_regressions::run),
        ),
        (
            "spec_astralis_features",
            Box::new(move |h| suites::spec_astralis_features::run(h, ext_registry)),
        ),
    ];

    let mut executed = 0usize;
    let mut failures: Vec<(String, String)> = Vec::new();

    for (name, runner) in suites {
        if !should_run(name) {
            continue;
        }
        executed += 1;
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| runner(&harness))) {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "panic with non-string payload".to_string()
            };
            failures.push((name.to_string(), msg));
        }
    }

    assert!(
        executed > 0,
        "ASTRALIS_WEB_SUITES filter matched 0 suites"
    );

    if !failures.is_empty() {
        let summary = failures
            .iter()
            .map(|(name, msg)| format!("--- {name} ---\n{msg}"))
            .collect::<Vec<_>>()
            .join("\n\n");
        panic!(
            "{} of {} web-spec suite(s) failed:\n\n{summary}",
            failures.len(),
            executed
        );
    }
}
