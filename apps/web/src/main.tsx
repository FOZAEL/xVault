// SPDX-License-Identifier: AGPL-3.0-only
import "./lib/trusted-types"; // first: before anything can reach a DOM sink
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { SendAccessScreen } from "./screens/SendAccess";
import { installArgon2Worker } from "./lib/argon2";

installArgon2Worker();

/** A send link opens its own page, without the vault. */
function Root() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const h = () => setHash(location.hash);
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  return hash.startsWith("#/send/") ? <SendAccessScreen key={hash} hash={hash} /> : <App />;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
