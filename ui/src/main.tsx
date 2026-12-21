import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { Shell } from "./app/Shell";
import { ThemeProvider } from "./theme/ThemeProvider";
import "./theme/tokens.css";
import "./styles/base.css";
import "./styles/components.css";
import "./styles/graph.css";
import "./styles/pages.css";
import "./styles/response.css";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root");

createRoot(root).render(
  <StrictMode>
    <ThemeProvider>
      <BrowserRouter>
        <Shell />
      </BrowserRouter>
    </ThemeProvider>
  </StrictMode>,
);
