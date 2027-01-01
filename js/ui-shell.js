// GGE Infinity Studio 100dvh Tab Controller & Client-Side Receipt Uploader

function initShell() {
  const body = document.body;
  const tabButtons = Array.from(document.querySelectorAll("[data-tab-target]"));
  const panes = Array.from(document.querySelectorAll(".tab-pane[data-tab-pane]"));

  function activateTab(tabId) {
    if (!tabId) return;
    body.setAttribute("data-active-tab", tabId);

    for (const btn of tabButtons) {
      const match = btn.getAttribute("data-tab-target") === tabId;
      btn.classList.toggle("is-active", match);
      btn.setAttribute("aria-selected", match ? "true" : "false");
    }

    // On desktop, assistant is always visible on the right column, so only switch left panes
    if (tabId !== "assistant") {
      for (const pane of panes) {
        const match = pane.getAttribute("data-tab-pane") === tabId;
        pane.classList.toggle("is-active", match);
      }
    }
  }

  for (const btn of tabButtons) {
    btn.addEventListener("click", () => {
      activateTab(btn.getAttribute("data-tab-target"));
    });
  }

  // "Verify Now" shortcut inside Inputs tab switches back to Gate and runs full verification
  const btnJumpRun = document.querySelector("#btn-jump-run");
  const btnRunAll = document.querySelector("#btn-run-all");
  if (btnJumpRun) {
    btnJumpRun.addEventListener("click", () => {
      activateTab("gate");
      if (btnRunAll) btnRunAll.click();
    });
  }

  // Optional local .json receipt file loader (100% browser-local, zero upload to server)
  const fileInput = document.querySelector("#upload-receipt-file");
  const receiptBox = document.querySelector("#receipt-json");
  if (fileInput && receiptBox) {
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        JSON.parse(text); // Validate JSON before injecting
        receiptBox.value = text;
        receiptBox.dispatchEvent(new Event("input", { bubbles: true }));
      } catch (err) {
        receiptBox.value = `// Invalid JSON file: ${err?.message || err}`;
        receiptBox.dispatchEvent(new Event("input", { bubbles: true }));
      } finally {
        fileInput.value = "";
      }
    });
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initShell);
} else {
  initShell();
}
