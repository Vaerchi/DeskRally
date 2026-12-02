/**
 * docs/80: get the technician's attention when something happens while the console tab is NOT in front - a desktop
 * notification (only with permission), a short tone, and a "●" in the tab title until the tab regains focus.
 * Every signal is optional and fails quiet: no Notification API, a denied permission or a blocked AudioContext simply
 * skip that signal. Nothing here runs while the tab is focused (the panel already shows the state).
 */

const TITLE_MARK = "● ";

/** Ask for notification permission. Call from a user gesture (e.g. Start); a "default" answer is fine. */
export function requestAttentionPermission(): void {
  try {
    if (typeof Notification !== "undefined" && Notification.permission === "default") {
      void Notification.requestPermission().catch(() => {});
    }
  } catch { /* optional */ }
}

function tabIsAway(): boolean {
  try { return document.hidden || !document.hasFocus(); } catch { return false; }
}

function tone(): void {
  try {
    const Ctx = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!Ctx) return;
    const ctx = new Ctx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.frequency.value = 880;
    gain.gain.setValueAtTime(0.12, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.35);
    osc.connect(gain).connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.35);
    osc.onended = () => { void ctx.close().catch(() => {}); };
  } catch { /* optional */ }
}

function markTitle(): void {
  try {
    if (document.title.startsWith(TITLE_MARK)) return;
    document.title = TITLE_MARK + document.title;
    const clear = () => {
      if (document.title.startsWith(TITLE_MARK)) document.title = document.title.slice(TITLE_MARK.length);
      window.removeEventListener("focus", clear);
    };
    window.addEventListener("focus", clear);
  } catch { /* optional */ }
}

/** Signal `message` if the tab is away. Returns whether it signalled (for tests and callers that care). */
export function alertIfAway(message: string, title = "DeskRally support"): boolean {
  if (!tabIsAway()) return false;
  try {
    if (typeof Notification !== "undefined" && Notification.permission === "granted") {
      const n = new Notification(title, { body: message, tag: "deskrally-support" });
      n.onclick = () => { try { window.focus(); n.close(); } catch { /* optional */ } };
    }
  } catch { /* optional */ }
  tone();
  markTitle();
  return true;
}
