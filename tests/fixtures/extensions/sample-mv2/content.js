// Astralis Sample MV2 content script
(function () {
  "use strict";

  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.setAttribute("data-astralis-mv2", "active");
    if (typeof chrome !== "undefined" && chrome.runtime) {
      const manifest = chrome.runtime.getManifest();
      document.documentElement.setAttribute("data-astralis-mv2-id", chrome.runtime.id);
      document.documentElement.setAttribute("data-astralis-mv2-version", manifest.version);
      document.documentElement.setAttribute(
        "data-astralis-mv2-popup-url",
        chrome.runtime.getURL("popup.html")
      );
    }
  }

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.set({ lastMv2Injection: Date.now() }, function () {
      chrome.storage.local.get("lastMv2Injection", function () {});
    });
  }
})();
