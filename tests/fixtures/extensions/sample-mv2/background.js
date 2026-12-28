// Astralis Sample MV2 background script (callback-style chrome.* API)
(function () {
  "use strict";

  const manifest = chrome.runtime.getManifest();

  chrome.browserAction.setTitle({ title: manifest.name + " v" + manifest.version });
  chrome.browserAction.setBadgeText({ text: "MV2" });
  chrome.browserAction.setBadgeBackgroundColor({ color: "#2E7D32" });

  chrome.storage.local.set({ mv2BackgroundReady: true, mv2Version: manifest.version }, function () {
    chrome.storage.local.get(["mv2BackgroundReady"], function (items) {
      if (items && items.mv2BackgroundReady && typeof console !== "undefined") {
        console.debug("[sample-mv2] background initialized:", chrome.runtime.id);
      }
    });
  });

  chrome.runtime.onMessage.addListener(function (message, _sender, sendResponse) {
    if (message && message.type === "ping") {
      if (typeof sendResponse === "function") {
        sendResponse({ ok: true, from: "sample-mv2", id: chrome.runtime.id });
      }
    }
  });
})();
