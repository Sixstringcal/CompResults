/* CompResults Service Worker — Web Push Record Alerts */
self.addEventListener("install", (event) => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {
    title: "CompResults Record Alert",
    body: "A new WCA record was just set!",
    url: "./",
    tag: "compresults-record",
    icon: "./icons/icon-192.png",
    badge: "./icons/badge-96.png",
  };
  try {
    if (event.data) {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        payload = {
          title: parsed.title || payload.title,
          body: parsed.body || payload.body,
          url: parsed.url || payload.url,
          tag: parsed.tag || payload.tag,
          icon: "./icons/icon-192.png",
          badge: "./icons/badge-96.png",
          record: parsed.record || null,
        };
      }
    }
  } catch {
    try {
      const txt = event.data ? event.data.text() : "";
      if (txt) payload.body = txt;
    } catch {}
  }

  event.waitUntil(
    (async () => {
      // Notify any open CompResults tabs so they can show an in-app toast too
      const allClients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      for (const client of allClients) {
        try {
          client.postMessage({ type: "COMPRESULTS_RECORD_PUSH", payload });
        } catch {}
      }

      await self.registration.showNotification(payload.title, {
        body: payload.body,
        icon: payload.icon,
        badge: payload.badge,
        tag: payload.tag,
        renotify: true,
        data: { url: payload.url, record: payload.record || null },
      });
    })()
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const rawUrl = (event.notification && event.notification.data && event.notification.data.url) || "./";
  const targetUrl = new URL(rawUrl, self.registration.scope).href;

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        try {
          const clientOrigin = new URL(client.url).origin;
          const targetOrigin = new URL(targetUrl).origin;
          if (clientOrigin === targetOrigin && "focus" in client) {
            if ("navigate" in client && client.url !== targetUrl) {
              return client.navigate(targetUrl).then(() => client.focus()).catch(() => client.focus());
            }
            return client.focus();
          }
        } catch {}
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
