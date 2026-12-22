import "@testing-library/jest-dom/vitest";

// jsdom has no EventSource; App.jsx opens one unconditionally on mount. A minimal inert stub is enough --
// individual tests don't exercise the live SSE stream, only the initial-load / connection-error behavior.
if (typeof globalThis.EventSource === "undefined") {
  globalThis.EventSource = class {
    constructor() { this.onmessage = null; this.onerror = null; }
    close() {}
  };
}
