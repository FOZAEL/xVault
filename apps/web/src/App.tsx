// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState } from "react";
import { lockAccount } from "@xvault/crypto";
import { api, setToken, setUnauthorizedHandler, type SealStatus, type ServerConfig } from "./lib/api";
import type { Session } from "./lib/session";
import { SetupScreen } from "./screens/Setup";
import { UnsealScreen } from "./screens/Unseal";
import { CreateAccountScreen, LoginScreen, RecoverScreen } from "./screens/Account";
import { VaultScreen } from "./screens/Vault";
import { AuthCard, Button, Spinner, errMsg } from "./components/ui";

type View =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "setup" }
  | { kind: "unseal"; status: SealStatus }
  | { kind: "auth"; config: ServerConfig; mode: "login" | "signup" | "recover" }
  | { kind: "vault"; session: Session };

export function App() {
  const [view, setView] = useState<View>({ kind: "loading" });

  const refresh = useCallback(async (mode: "login" | "signup" | "recover" = "login") => {
    try {
      const st = await api.sealStatus();
      if (!st.initialized) return setView({ kind: "setup" });
      if (st.sealed) return setView({ kind: "unseal", status: st });
      const config = await api.config();
      setView({ kind: "auth", config, mode: config.setup_required ? "signup" : mode });
    } catch (e) {
      setView({ kind: "error", message: errMsg(e) });
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const lock = useCallback(() => {
    setView((v) => {
      if (v.kind === "vault") {
        api.logout().catch(() => {});
        lockAccount(v.session.account);
      }
      return { kind: "loading" };
    });
    setToken(null);
    refresh();
  }, [refresh]);

  useEffect(() => {
    setUnauthorizedHandler(lock);
    const onHide = () => {
      // Closing the tab drops keys; nothing decrypted is ever persisted.
    };
    window.addEventListener("pagehide", onHide);
    return () => {
      setUnauthorizedHandler(null);
      window.removeEventListener("pagehide", onHide);
    };
  }, [lock]);

  switch (view.kind) {
    case "loading":
      return <Spinner label="Connecting…" />;
    case "error":
      return (
        <AuthCard title="Cannot reach the server" subtitle={view.message}>
          <Button className="w-full" onClick={() => refresh()}>
            Try again
          </Button>
        </AuthCard>
      );
    case "setup":
      return <SetupScreen onDone={() => refresh()} />;
    case "unseal":
      return (
        <UnsealScreen
          status={view.status}
          onChange={(st) => (st.sealed ? setView({ kind: "unseal", status: st }) : refresh())}
        />
      );
    case "auth": {
      const onSession = (session: Session) => setView({ kind: "vault", session });
      if (view.mode === "signup")
        return (
          <CreateAccountScreen
            owner={view.config.setup_required}
            onSession={onSession}
            onLogin={() => setView({ ...view, mode: "login" })}
          />
        );
      if (view.mode === "recover") return <RecoverScreen onSession={onSession} onBack={() => setView({ ...view, mode: "login" })} />;
      return (
        <LoginScreen
          onSession={onSession}
          onRecover={() => setView({ ...view, mode: "recover" })}
          onSignup={view.config.signup_open ? () => setView({ ...view, mode: "signup" }) : undefined}
        />
      );
    }
    case "vault":
      return <VaultScreen session={view.session} onLock={lock} onSealed={() => refresh()} />;
  }
}
