import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { EnterpriseWorkspace } from "./features/enterprise/Workspace";
import "./base.css";
import "./workspace.css";
import "./components.css";
import "./glass.css";
import "./features/enterprise/enterprise.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <EnterpriseWorkspace />
  </StrictMode>,
);
