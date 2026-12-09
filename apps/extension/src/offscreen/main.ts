// SPDX-License-Identifier: AGPL-3.0-only
// Offscreen document: the only extension context that can touch the clipboard
// after the popup has closed. It exists for a moment to clear a copied secret.
chrome.runtime.onMessage.addListener((msg: { target?: string; type?: string }, sender, reply) => {
  if (sender.id !== chrome.runtime.id || msg.target !== "offscreen" || msg.type !== "clearClipboard") return false;
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData("text/plain", "");
    e.preventDefault();
  };
  document.addEventListener("copy", onCopy);
  document.execCommand("copy");
  document.removeEventListener("copy", onCopy);
  reply(true);
  return false;
});
