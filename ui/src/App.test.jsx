import React from "react";
import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import App from "./App.jsx";

// Simulates a response from a plain static file server (e.g. `python -m http.server` on ui/dist) rather
// than the real FastAPI backend: a 404 HTML page, not JSON -- exactly the real-world failure that used to
// leave the dashboard stuck on "Loading..." forever with no visible error.
function staticServer404Fetch() {
  return vi.fn(() => Promise.resolve(new Response("<html>404</html>", { status: 404, headers: { "content-type": "text/html" } })));
}

describe("App: backend connectivity", () => {
  let originalFetch;
  beforeEach(() => { originalFetch = global.fetch; });
  afterEach(() => { global.fetch = originalFetch; vi.restoreAllMocks(); });

  it("shows a connection-error banner (not an infinite silent Loading state) when the API is unreachable", async () => {
    global.fetch = staticServer404Fetch();
    render(<App />);
    await waitFor(() => expect(screen.getByText(/Can't reach the backend API/i)).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.getByText(/not a plain static file server/i)).toBeInTheDocument();
    expect(screen.getByText("Loading…")).toBeInTheDocument(); // still shown underneath, but no longer silent
  });

  it("disables the execution controls while the backend is unreachable", async () => {
    global.fetch = staticServer404Fetch();
    render(<App />);
    await waitFor(() => expect(screen.getByText(/Can't reach the backend API/i)).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.getByRole("button", { name: "Start" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Pause" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Resume" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Kill switch" })).toBeDisabled();
  });

  it("enters demo mode with sample data and keeps controls disabled, on request", async () => {
    global.fetch = staticServer404Fetch();
    render(<App />);
    await waitFor(() => expect(screen.getByText(/Can't reach the backend API/i)).toBeInTheDocument(), { timeout: 3000 });
    fireEvent.click(screen.getByRole("button", { name: /Preview with demo data instead/i }));
    expect(await screen.findByText(/Demo mode -- showing sample data/i)).toBeInTheDocument();
    expect(screen.getByText(/Sample Co\./)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start" })).toBeDisabled();
  });

  it("demo mode's Findings & Review tab shows sample findings with severities, and review actions are disabled", async () => {
    global.fetch = staticServer404Fetch();
    render(<App />);
    await waitFor(() => expect(screen.getByText(/Can't reach the backend API/i)).toBeInTheDocument(), { timeout: 3000 });
    fireEvent.click(screen.getByRole("button", { name: /Preview with demo data instead/i }));
    await screen.findByText(/Demo mode -- showing sample data/i);
    fireEvent.click(screen.getByRole("button", { name: "Findings & Review" }));
    expect(await screen.findByText(/Refund issued above approval threshold/i)).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    window.alert = vi.fn();
    fireEvent.click(screen.getByText(/Refund issued above approval threshold/i));
    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(window.alert).toHaveBeenCalledWith(expect.stringMatching(/disabled in demo mode/i));
  });

  it("shows no connection-error banner and enables controls when the real backend answers", async () => {
    global.fetch = vi.fn((url) => {
      if (String(url).includes("/api/engagement")) {
        return Promise.resolve(new Response(JSON.stringify({
          name: "demo", client: "Demo Retail", environment: "sandbox", phase: "attack", error: null,
          budget: { tokens: 10, max_tokens: 100, cost_usd: 0.1, max_cost_usd: 5 },
          components: 5, attempts_done: 1, attempts_total: 10, findings_so_far: 0,
        }), { status: 200, headers: { "content-type": "application/json" } }));
      }
      return Promise.resolve(new Response(JSON.stringify({ ready: false }), { status: 200, headers: { "content-type": "application/json" } }));
    });
    render(<App />);
    await waitFor(() => expect(screen.getByText(/Demo Retail/)).toBeInTheDocument(), { timeout: 3000 });
    expect(screen.queryByText(/Can't reach the backend API/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Start" })).not.toBeDisabled();
  });
});
