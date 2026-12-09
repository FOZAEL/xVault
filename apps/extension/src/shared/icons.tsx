// SPDX-License-Identifier: AGPL-3.0-only
import {
  Braces, CreditCard, Database, FileBadge, FileText, Fingerprint, Globe, IdCard, KeyRound, KeySquare, ListChecks, Server,
  Terminal, Wallet, Wifi, type LucideIcon,
} from "lucide-react";
import { templateFor } from "@xvault/crypto";

const ICONS: Record<string, LucideIcon> = {
  Braces, CreditCard, Database, FileBadge, FileText, Fingerprint, Globe, IdCard, KeyRound, KeySquare, ListChecks, Server, Terminal, Wallet, Wifi,
};

export function iconFor(type: string | undefined): LucideIcon {
  if (!type) return KeyRound;
  return ICONS[templateFor(type).icon] ?? KeyRound;
}
