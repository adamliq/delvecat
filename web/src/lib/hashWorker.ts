/// <reference lib="webworker" />
// SHA-256 of a catalog shard off the page's thread: browsers digest on the calling thread,
// about 130 ms per 100 MB, which froze the page while a large catalog loaded.
self.onmessage = async (ev: MessageEvent<{ id: number; data: ArrayBuffer }>) => {
  const { id, data } = ev.data;
  try {
    const digest = await crypto.subtle.digest("SHA-256", data);
    const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
    self.postMessage({ id, hex });
  } catch (e) {
    self.postMessage({ id, error: String(e) });
  }
};
