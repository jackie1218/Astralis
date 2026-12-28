// Astralis Sample MV3 service worker (Promise-style chrome.* / browser.* API)
async function initServiceWorker() {
  const manifest = chrome.runtime.getManifest();
  await chrome.action.setTitle({ title: `${manifest.name} v${manifest.version}` });
  await chrome.action.setBadgeText({ text: "MV3" });
  await chrome.action.setBadgeBackgroundColor({ color: "#1565C0" });
  await chrome.storage.session.set({ swStarted: true, version: manifest.version });
  await chrome.alarms.create("mv3-heartbeat", { periodInMinutes: 15 });
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.type === "status" && typeof sendResponse === "function") {
      sendResponse({ ok: true, mv: 3, id: chrome.runtime.id });
    }
  });
  void initServiceWorker();
}
