// SPDX-License-Identifier: AGPL-3.0-only
import "./lib/trusted-types"; // first: before anything can reach a DOM sink
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import { App } from "./App";
import { installArgon2Worker } from "./lib/argon2";

installArgon2Worker();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
