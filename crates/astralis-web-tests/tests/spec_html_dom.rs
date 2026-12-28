//! Web-Spec Conformance Suite 1: HTML5, DOM, Shadow DOM, Custom Elements & XPath.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};

#[test]
fn spec_html_dom_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_html_dom");

    suite.run("html5_doctype_standards_vs_quirks_mode", || {
        let std_view = harness.load_html(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"></head><body>ok</body></html>",
        )?;
        let std_mode = harness.eval_string(&std_view, "document.compatMode")?;
        if std_mode != "CSS1Compat" {
            return Err(format!("Expected CSS1Compat for HTML5 DOCTYPE, got {std_mode}"));
        }

        let quirks_view = harness.load_html("<html><body>quirks</body></html>")?;
        let quirks_mode = harness.eval_string(&quirks_view, "document.compatMode")?;
        if quirks_mode != "BackCompat" {
            return Err(format!(
                "Expected BackCompat without DOCTYPE, got {quirks_mode}"
            ));
        }
        Ok(())
    });

    suite.run("html5_semantic_template_details_and_forms", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>HTML5 Elements</title></head>
<body>
  <header><nav>Nav</nav></header>
  <main>
    <article><section><aside>Aside</aside></section></article>
    <template id="tpl">
      <div class="cloned-card"><span class="label">Inert Template</span></div>
      <script>window.__templateScriptExecuted = true;</script>
    </template>
    <div id="mount"></div>
    <details id="det">
      <summary id="sum">Toggle</summary>
      <p>Hidden details content</p>
    </details>
    <form id="signup">
      <input id="email" name="email" type="email" required value="">
      <input id="age" name="age" type="number" min="18" max="120" required value="25">
      <input id="nick" name="nick" type="text" value="astralis">
    </form>
  </main>
  <footer>Footer</footer>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const semanticTags = ['header', 'nav', 'main', 'article', 'section', 'aside', 'footer'];
            const allPresent = semanticTags.every(tag => document.querySelector(tag) instanceof HTMLElement);

            // Template content is inert until cloned into the active document
            const inertBeforeClone = (window.__templateScriptExecuted === undefined);
            const tpl = document.getElementById('tpl');
            const isDocFrag = tpl.content instanceof DocumentFragment;
            const beforeCount = document.querySelectorAll('.cloned-card').length;
            const clone = tpl.content.cloneNode(true);
            document.getElementById('mount').appendChild(clone);
            const afterCount = document.querySelectorAll('.cloned-card').length;
            const clonedText = document.querySelector('.cloned-card .label').textContent;

            // <details> toggle via property & summary click
            const det = document.getElementById('det');
            const initialOpen = det.open;
            det.open = true;
            const afterPropOpen = det.open && det.hasAttribute('open');
            document.getElementById('sum').click();
            const afterSummaryClick = det.open;

            // Form constraint validation & FormData
            const form = document.getElementById('signup');
            const email = document.getElementById('email');
            const invalidInitially = !form.checkValidity() && !email.checkValidity() && email.validity.valueMissing;
            email.value = 'not-an-email';
            const invalidFormat = !email.checkValidity() && email.validity.typeMismatch;
            email.value = 'pilot@astralis.dev';
            const validAfterFix = form.checkValidity() && email.checkValidity();

            const fd = new FormData(form);
            const fdEntries = Object.fromEntries(fd.entries());

            return {
              allPresent,
              inertBeforeClone,
              isDocFrag,
              beforeCount,
              afterCount,
              clonedText,
              initialOpen,
              afterPropOpen,
              afterSummaryClick,
              invalidInitially,
              invalidFormat,
              validAfterFix,
              fdEntries,
            };
            "#,
        )?;

        assert_eq!(res["allPresent"], true);
        assert_eq!(res["inertBeforeClone"], true);
        assert_eq!(res["isDocFrag"], true);
        assert_eq!(res["beforeCount"], 0);
        assert_eq!(res["afterCount"], 1);
        assert_eq!(res["clonedText"], "Inert Template");
        assert_eq!(res["initialOpen"], false);
        assert_eq!(res["afterPropOpen"], true);
        assert_eq!(res["afterSummaryClick"], false);
        assert_eq!(res["invalidInitially"], true);
        assert_eq!(res["invalidFormat"], true);
        assert_eq!(res["validAfterFix"], true);
        assert_eq!(res["fdEntries"]["email"], "pilot@astralis.dev");
        assert_eq!(res["fdEntries"]["age"], "25");
        assert_eq!(res["fdEntries"]["nick"], "astralis");
        Ok(())
    });

    suite.run("history_api_push_and_replace_state", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>History</body></html>")?;
        let res = harness.eval_json(
            &view,
            r#"
            const initialLen = history.length;
            history.pushState({ page: 1, tag: 'alpha' }, '', '/virtual/page-1?q=42#sec');
            const afterPush = {
              pathname: location.pathname,
              search: location.search,
              hash: location.hash,
              state: history.state,
              lenDelta: history.length - initialLen,
            };
            history.replaceState({ page: 2, tag: 'beta' }, '', '/virtual/page-2');
            const afterReplace = {
              pathname: location.pathname,
              search: location.search,
              hash: location.hash,
              state: history.state,
            };
            return { afterPush, afterReplace };
            "#,
        )?;

        assert_eq!(res["afterPush"]["pathname"], "/virtual/page-1");
        assert_eq!(res["afterPush"]["search"], "?q=42");
        assert_eq!(res["afterPush"]["hash"], "#sec");
        assert_eq!(res["afterPush"]["state"]["page"], 1);
        assert_eq!(res["afterPush"]["state"]["tag"], "alpha");
        assert!(res["afterPush"]["lenDelta"].as_i64().unwrap_or(0) >= 1);

        assert_eq!(res["afterReplace"]["pathname"], "/virtual/page-2");
        assert_eq!(res["afterReplace"]["search"], "");
        assert_eq!(res["afterReplace"]["hash"], "");
        assert_eq!(res["afterReplace"]["state"]["page"], 2);
        assert_eq!(res["afterReplace"]["state"]["tag"], "beta");
        Ok(())
    });

    suite.run("dom_tree_fragment_range_treewalker_mutation_observer", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html><body>
  <div id="container"><span id="a">Hello</span> <span id="b">World</span></div>
  <ul id="list"></ul>
</body></html>"#,
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // DocumentFragment batch insertion
            const ul = document.getElementById('list');
            const frag = document.createDocumentFragment();
            for (const item of ['one', 'two', 'three']) {
              const li = document.createElement('li');
              li.textContent = item;
              frag.appendChild(li);
            }
            ul.appendChild(frag);
            const fragEmptyAfterAppend = frag.childNodes.length === 0;
            const listItems = Array.from(ul.children).map(el => el.textContent);

            // Range selection & text extraction
            const range = document.createRange();
            const spanA = document.getElementById('a').firstChild;
            const spanB = document.getElementById('b').firstChild;
            range.setStart(spanA, 1);
            range.setEnd(spanB, 3);
            const rangeText = range.toString();

            // TreeWalker over element nodes
            const walker = document.createTreeWalker(ul, NodeFilter.SHOW_ELEMENT);
            const walked = [];
            while (walker.nextNode()) {
              walked.push(walker.currentNode.textContent);
            }

            // MutationObserver (childList + attributes)
            const records = await new Promise((resolve) => {
              const collected = [];
              const obs = new MutationObserver((muts) => {
                for (const m of muts) {
                  collected.push({
                    type: m.type,
                    added: m.addedNodes.length,
                    attr: m.attributeName,
                  });
                }
                obs.disconnect();
                resolve(collected);
              });
              obs.observe(ul, { childList: true, attributes: true });
              const extra = document.createElement('li');
              extra.textContent = 'four';
              ul.appendChild(extra);
              ul.setAttribute('data-mutated', 'yes');
            });

            return {
              fragEmptyAfterAppend,
              listItems,
              rangeText,
              walked,
              records,
            };
            "#,
        )?;

        assert_eq!(res["fragEmptyAfterAppend"], true);
        assert_eq!(res["listItems"], serde_json::json!(["one", "two", "three"]));
        assert_eq!(res["rangeText"], "ello Wor");
        assert_eq!(res["walked"], serde_json::json!(["one", "two", "three"]));
        let records = res["records"].as_array().expect("MutationObserver records");
        assert!(
            records.iter().any(|r| r["type"] == "childList" && r["added"] == 1),
            "Expected childList mutation record, got {records:?}"
        );
        assert!(
            records
                .iter()
                .any(|r| r["type"] == "attributes" && r["attr"] == "data-mutated"),
            "Expected attributes mutation record, got {records:?}"
        );
        Ok(())
    });

    suite.run("shadow_dom_open_closed_slots_and_style_encapsulation", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    p { color: rgb(220, 20, 60); }
  </style>
</head>
<body>
  <p id="light-p">Light DOM</p>
  <div id="open-host"><span slot="title" id="projected">Projected Title</span><em id="default-proj">Default Body</em></div>
  <div id="closed-host"></div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const openHost = document.getElementById('open-host');
            const openRoot = openHost.attachShadow({ mode: 'open' });
            openRoot.innerHTML = `
              <style>p { color: rgb(0, 128, 0); }</style>
              <p id="shadow-p">Inside Shadow</p>
              <slot name="title"></slot>
              <slot></slot>
            `;

            const closedHost = document.getElementById('closed-host');
            const closedRoot = closedHost.attachShadow({ mode: 'closed' });
            closedRoot.innerHTML = '<div id="secret">Closed Secret</div>';

            const openExposed = openHost.shadowRoot === openRoot;
            const closedHidden = closedHost.shadowRoot === null;
            const closedInternalText = closedRoot.getElementById('secret').textContent;

            // Style encapsulation: outer p stays crimson, shadow p is green
            const lightColor = getComputedStyle(document.getElementById('light-p')).color;
            const shadowColor = getComputedStyle(openRoot.getElementById('shadow-p')).color;

            // Slot projection
            const titleSlot = openRoot.querySelector('slot[name="title"]');
            const defaultSlot = openRoot.querySelector('slot:not([name])');
            const assignedTitle = titleSlot.assignedElements().map(e => e.id);
            const assignedDefault = defaultSlot.assignedElements().map(e => e.id);
            const assignedSlotMatch = document.getElementById('projected').assignedSlot === titleSlot;

            return {
              openExposed,
              closedHidden,
              closedInternalText,
              lightColor,
              shadowColor,
              assignedTitle,
              assignedDefault,
              assignedSlotMatch,
            };
            "#,
        )?;

        assert_eq!(res["openExposed"], true);
        assert_eq!(res["closedHidden"], true);
        assert_eq!(res["closedInternalText"], "Closed Secret");
        assert_eq!(res["lightColor"], "rgb(220, 20, 60)");
        assert_eq!(res["shadowColor"], "rgb(0, 128, 0)");
        assert_eq!(res["assignedTitle"], serde_json::json!(["projected"]));
        assert_eq!(res["assignedDefault"], serde_json::json!(["default-proj"]));
        assert_eq!(res["assignedSlotMatch"], true);
        Ok(())
    });

    suite.run("custom_elements_lifecycle_and_observed_attributes", || {
        let view = harness.load_html("<!DOCTYPE html><html><body><div id=\"host\"></div></body></html>")?;

        let res = harness.eval_json(
            &view,
            r#"
            const events = [];
            class AstralisBadge extends HTMLElement {
              static get observedAttributes() {
                return ['label', 'count'];
              }
              constructor() {
                super();
                events.push('constructed');
              }
              connectedCallback() {
                events.push('connected');
                this.textContent = `${this.getAttribute('label') || ''}:${this.getAttribute('count') || '0'}`;
              }
              disconnectedCallback() {
                events.push('disconnected');
              }
              attributeChangedCallback(name, oldVal, newVal) {
                events.push(`attr:${name}:${oldVal}->${newVal}`);
                if (this.isConnected) {
                  this.textContent = `${this.getAttribute('label') || ''}:${this.getAttribute('count') || '0'}`;
                }
              }
            }

            customElements.define('astralis-badge', AstralisBadge);
            const definedCtor = customElements.get('astralis-badge') === AstralisBadge;

            const el = document.createElement('astralis-badge');
            el.setAttribute('label', 'specs');
            document.getElementById('host').appendChild(el);
            el.setAttribute('count', '7');
            const renderedText = el.textContent;
            el.remove();

            return {
              definedCtor,
              isInstance: el instanceof AstralisBadge,
              renderedText,
              events,
            };
            "#,
        )?;

        assert_eq!(res["definedCtor"], true);
        assert_eq!(res["isInstance"], true);
        assert_eq!(res["renderedText"], "specs:7");
        let events: Vec<String> = res["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            events,
            vec![
                "constructed",
                "attr:label:null->specs",
                "connected",
                "attr:count:null->7",
                "disconnected",
            ]
        );
        Ok(())
    });

    suite.run("xpath_document_evaluate", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html><body>
  <ul id="inventory">
    <li data-kind="fruit">Apple</li>
    <li data-kind="veg">Carrot</li>
    <li data-kind="fruit">Mango</li>
    <li data-kind="fruit">Pear</li>
  </ul>
</body></html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const snap = document.evaluate(
              '//li[@data-kind="fruit"]',
              document,
              null,
              XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,
              null
            );
            const fruits = [];
            for (let i = 0; i < snap.snapshotLength; i++) {
              fruits.push(snap.snapshotItem(i).textContent);
            }

            const totalCount = document.evaluate(
              'count(//ul[@id="inventory"]/li)',
              document,
              null,
              XPathResult.NUMBER_TYPE,
              null
            ).numberValue;

            const firstVeg = document.evaluate(
              'string(//li[@data-kind="veg"][1])',
              document,
              null,
              XPathResult.STRING_TYPE,
              null
            ).stringValue;

            return { fruits, totalCount, firstVeg };
            "#,
        )?;

        assert_eq!(res["fruits"], serde_json::json!(["Apple", "Mango", "Pear"]));
        assert_eq!(res["totalCount"], 4.0);
        assert_eq!(res["firstVeg"], "Carrot");
        Ok(())
    });

    suite.finish();
}
