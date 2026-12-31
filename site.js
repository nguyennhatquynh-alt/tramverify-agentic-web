import { App } from "./js/app.js";
import { ChatFollow } from "./chat-follow.js";

export class AssistantMount {
  static GREETING =
    "I can inspect TramVerify Ed25519 receipts, run exact-SHA cryptographic verification, audit PR diffs for test-oracle sabotage, and export fail-closed merge decision bundles.";

  static async start() {
    if (App.page) {
      App.page.setConfirmHandler((args) => AssistantMount.showConfirmDialog(args));
    }
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Assistant ready — add your BYOK API key in AI model settings below to chat."
          : "Assistant connected to TramVerify Agentic Trust Gate.";
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent =
          "Assistant runtime unavailable. All local Ed25519 verification and oracle checks still work directly on this page.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  static async review(items) {
    if (!Array.isArray(items) || items.length === 0) return false;
    if (items.length > 1) {
      throw new Error("Bundled irreversible actions are not permitted; confirm one action at a time.");
    }
    const item = items[0];
    if (item.action !== "export_audit_decision_bundle") {
      return AssistantMount.defaultReview ? AssistantMount.defaultReview(items) : true;
    }
    return AssistantMount.showConfirmDialog(item.arguments || {});
  }

  static showConfirmDialog(args) {
    const dialog = document.querySelector("#confirm-dialog");
    const details = document.querySelector("#confirm-dialog-details");
    const btnConfirm = document.querySelector("#confirm-dialog-accept");
    const btnDecline = document.querySelector("#confirm-dialog-decline");

    if (!dialog || !details || !btnConfirm || !btnDecline || dialog.open) {
      return Promise.resolve(false);
    }

    const active = App.page ? App.page.getActiveSummary() : {};
    const rows = [
      ["Action", "export_audit_decision_bundle (irreversible)"],
      ["Scenario", active.scenario_id || "(custom)"],
      ["Head SHA", active.expected_head_sha || "(none)"],
      ["Decision", args.decision || "(missing)"],
      ["Reviewer", args.reviewer_label || "agentic-gate"],
      ["Rationale", args.rationale || "(missing)"],
    ];

    details.textContent = "";
    for (const [label, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = String(value);
      details.appendChild(dt);
      details.appendChild(dd);
    }

    return new Promise((resolve) => {
      let settled = false;
      const finish = (accepted) => {
        if (settled) return;
        settled = true;
        btnConfirm.removeEventListener("click", onAccept);
        btnDecline.removeEventListener("click", onDecline);
        dialog.removeEventListener("cancel", onCancel);
        if (dialog.open) dialog.close();
        resolve(accepted);
      };

      const onAccept = () => finish(true);
      const onDecline = () => finish(false);
      const onCancel = (ev) => {
        ev.preventDefault();
        finish(false);
      };

      btnConfirm.addEventListener("click", onAccept);
      btnDecline.addEventListener("click", onDecline);
      dialog.addEventListener("cancel", onCancel);
      dialog.showModal();
    });
  }
}

AssistantMount.start();
