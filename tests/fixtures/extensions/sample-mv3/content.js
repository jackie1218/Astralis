// Astralis Sample MV3 content script
(function () {
  "use strict";

  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.setAttribute("data-astralis-mv3", "active");
    if (typeof browser !== "undefined" && browser.runtime) {
      const manifest = browser.runtime.getManifest();
      document.documentElement.setAttribute("data-astralis-mv3-id", browser.runtime.id);
      document.documentElement.setAttribute("data-astralis-mv3-version", manifest.version);
      document.documentElement.setAttribute(
        "data-astralis-mv3-resource-url",
        browser.runtime.getURL("web_accessible.txt")
      );
    }
  }
})();
