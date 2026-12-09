// SPDX-License-Identifier: AGPL-3.0-only
import { getDomain } from "tldts";

/** Registrable domain (eTLD+1, via the Public Suffix List), or the hostname for IPs and localhost. */
export function siteOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return getDomain(u.hostname, { allowPrivateDomains: true }) ?? u.hostname;
  } catch {
    return null;
  }
}

export function hostOf(url: string): string | null {
  try {
    return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname;
  } catch {
    return null;
  }
}

/** True when a saved URL belongs to the same site as the page. */
export function urlMatches(saved: string, pageUrl: string): boolean {
  const page = siteOf(pageUrl);
  const s = siteOf(/^[a-z]+:\/\//i.test(saved) ? saved : `https://${saved}`);
  return !!page && page === s;
}
