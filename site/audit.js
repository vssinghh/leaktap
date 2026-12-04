"use strict";

(function () {
  const copyTimers = new WeakMap();
  let lastAnnouncement = "";

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = document.createElement("textarea");
    field.value = text;
    field.setAttribute("readonly", "");
    field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
    document.body.append(field);
    field.select();
    try {
      return document.execCommand("copy");
    } finally {
      field.remove();
      if (previousFocus && typeof previousFocus.focus === "function") {
        previousFocus.focus({ preventScroll: true });
      }
    }
  }

  function reportCopy(button, ok) {
    const status = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    let message = ok ? "Copied" : "Copy failed";
    if (message === lastAnnouncement) {
      message += "\u00A0";
    }
    lastAnnouncement = message;
    if (status) {
      status.textContent = "";
      requestAnimationFrame(function () {
        status.textContent = message;
      });
    }
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    copyTimers.set(
      button,
      setTimeout(function () {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        if (status) {
          status.textContent = "";
        }
      }, 2000)
    );
  }

  async function copyFromTarget(button, target) {
    const text = target.matches("input, textarea")
      ? target.value
      : target.innerText.trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error("Copy failed");
      }
      reportCopy(button, true);
    } catch (_) {
      try {
        if (legacyCopy(text)) {
          reportCopy(button, true);
          return;
        }
      } catch (_err) {
        // Fall through to failure status
      }
      reportCopy(button, false);
    }
  }

  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      function (event) {
        if (event.command === "--copy" && event.source && event.target) {
          copyFromTarget(event.source, event.target);
        }
      },
      true
    );
  } else {
    document.addEventListener("click", function (event) {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) {
        copyFromTarget(button, target);
      }
    });
  }

  // Interactive setup checker on ai-coding-tools-disk-audit.html
  const TOOLS = {
    "claude-code": {
      name: "Claude Code",
      badge: "Plain text · prompt history kept forever",
      paths: {
        macos: "~/.claude/projects/<project>/<session>.jsonl, ~/.claude/history.jsonl, ~/.claude/paste-cache/, ~/.claude.json",
        linux: "~/.claude/projects/<project>/<session>.jsonl, ~/.claude/history.jsonl, ~/.claude/paste-cache/, ~/.claude.json",
        windows: "%USERPROFILE%\\.claude\\projects\\<project>\\<session>.jsonl, %USERPROFILE%\\.claude\\history.jsonl, %USERPROFILE%\\.claude.json"
      },
      gotcha: "Old session files expire after 30 days, but ~/.claude/history.jsonl (every prompt you type) is kept forever unless your org enforces HIPAA settings.",
      sourceLabel: "official docs",
      sourceUrl: "https://code.claude.com/docs/en/claude-directory",
      fix: "Lower cleanupPeriodDays in ~/.claude/settings.json, set CLAUDE_CODE_SKIP_PROMPT_HISTORY=1 in sensitive shells, and clear ~/.claude/history.jsonl manually.",
      coverage: "auto"
    },
    "codex": {
      name: "Codex CLI",
      badge: "Plain text + SQLite · kept forever",
      paths: {
        macos: "~/.codex/history.jsonl, ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl, ~/.codex/{state_5,logs_2,memories_1}.sqlite",
        linux: "~/.codex/history.jsonl, ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl, ~/.codex/{state_5,logs_2,memories_1}.sqlite",
        windows: "%USERPROFILE%\\.codex\\history.jsonl, %USERPROFILE%\\.codex\\sessions\\...\\rollout-*.jsonl, %USERPROFILE%\\.codex\\state_5.sqlite"
      },
      gotcha: "Codex keeps chats forever (compressing older ones into .zst files). It locks history.jsonl to your user account, but leaves full session transcripts readable by other local accounts on a shared computer.",
      sourceLabel: "source & #21660",
      sourceUrl: "https://github.com/openai/codex/issues/21660",
      fix: "Add persistence = \"none\" under [history] in ~/.codex/config.toml, and run chmod -R go-rwx ~/.codex/sessions on macOS or Linux.",
      coverage: "auto",
      note: "Note for Codex CLI: leaktap v0.4.3 scans plain .jsonl and SQLite files automatically, and skips compressed .jsonl.zst archives."
    },
    "cursor": {
      name: "Cursor",
      badge: "SQLite database + plain text · kept forever",
      paths: {
        macos: "~/Library/Application Support/Cursor/User/{global,workspace}Storage/state.vscdb, ~/.cursor/projects/*/agent-transcripts/*.jsonl",
        linux: "~/.config/Cursor/User/{global,workspace}Storage/state.vscdb, ~/.cursor/projects/*/agent-transcripts/*.jsonl",
        windows: "%APPDATA%\\Cursor\\User\\{global,workspace}Storage\\state.vscdb, %USERPROFILE%\\.cursor\\projects\\*\\agent-transcripts\\*.jsonl"
      },
      gotcha: "Chats never expire on their own, and deleting a thread from the sidebar can leave old data inside state.vscdb until you run Cursor's cleanup commands.",
      sourceLabel: "details below",
      sourceUrl: "#delete-catch",
      fix: "Open the Command Palette and run Developer: Delete Old Chats... followed by Developer: GC Agent KV Blobs, then clear ~/.cursor/projects/*/agent-transcripts/.",
      coverage: "auto"
    },
    "gemini-cli": {
      name: "Gemini CLI",
      badge: "Plain text · 30-day auto cleanup",
      paths: {
        macos: "~/.gemini/tmp/<project>/chats/session-*.jsonl, logs/session-*.jsonl, tool-outputs/, shell_history",
        linux: "~/.gemini/tmp/<project>/chats/session-*.jsonl, logs/session-*.jsonl, tool-outputs/, shell_history",
        windows: "%USERPROFILE%\\.gemini\\tmp\\<project>\\chats\\session-*.jsonl, shell_history"
      },
      gotcha: "Gemini CLI cleans up chats after 30 days by default, which is better than most tools here, though it skips shell_history and leaves files readable by other local accounts.",
      sourceLabel: "official docs",
      sourceUrl: "https://github.com/google-gemini/gemini-cli/blob/d2d10b90a3213704c77c31b58cbb5669cfdadecd/docs/cli/session-management.md#L159",
      fix: "Shorten general.sessionRetention.maxAge (for example to \"7d\") in ~/.gemini/settings.json, and clear ~/.gemini/tmp/*/shell_history separately.",
      coverage: "auto"
    },
    "windsurf": {
      name: "Windsurf",
      badge: "Encrypted chats · plain text rules & MCP config",
      paths: {
        macos: "~/.codeium/windsurf/{cascade,implicit}/*.pb (encrypted); ~/.codeium/windsurf/mcp_config.json (plain text)",
        linux: "~/.codeium/windsurf/{cascade,implicit}/*.pb (encrypted); ~/.codeium/windsurf/mcp_config.json (plain text)",
        windows: "%USERPROFILE%\\.codeium\\windsurf\\{cascade,implicit}\\*.pb (encrypted); %USERPROFILE%\\.codeium\\windsurf\\mcp_config.json (plain text)"
      },
      gotcha: "Windsurf is the only tool here that encrypts local chat files. Only your custom rules files (.windsurf/rules/) and mcp_config.json stay in plain text.",
      sourceLabel: "details below",
      sourceUrl: "#credit",
      fix: "Keep API keys out of .windsurf/rules/ and mcp_config.json by referencing environment variables instead of pasting raw keys.",
      coverage: "auto",
      note: "Note for Windsurf: leaktap v0.4.3 cannot read Windsurf's encrypted .pb chat files, and checks your plain-text rules, mcp_config.json, and editor state."
    },
    "cline": {
      name: "Cline",
      badge: "Plain text · kept forever",
      paths: {
        macos: "~/.cline/data/sessions/; older VS Code folder ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/",
        linux: "~/.cline/data/sessions/; older VS Code folder ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/",
        windows: "%USERPROFILE%\\.cline\\data\\sessions\\; older VS Code folder %APPDATA%\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\tasks\\"
      },
      gotcha: "Cline locks secrets.json to your account, but writes chat logs with normal permissions and leaves your old VS Code task folder behind after migrating to ~/.cline/data/.",
      sourceLabel: "storage docs",
      sourceUrl: "https://github.com/cline/cline/blob/fa6a3452b84b64cf6b04c59aebdb42f1386c540a/.clinerules/storage.md",
      fix: "Run chmod -R go-rwx ~/.cline/data/sessions on macOS or Linux, and delete the old VS Code saoudrizwan.claude-dev/tasks folder once migrated.",
      coverage: "both",
      explicitPath: {
        macos: "~/.cline/data",
        linux: "~/.cline/data",
        windows: "%USERPROFILE%\\.cline\\data"
      }
    },
    "aider": {
      name: "Aider",
      badge: "Plain text inside your repo · kept forever",
      paths: {
        macos: "<your-repo>/.aider.chat.history.md, <your-repo>/.aider.input.history",
        linux: "<your-repo>/.aider.chat.history.md, <your-repo>/.aider.input.history",
        windows: "<your-repo>\\.aider.chat.history.md, <your-repo>\\.aider.input.history"
      },
      gotcha: "Aider scrubs startup command-line flags like --api-key, not pasted secrets inside your chats. Adding .aider* to .gitignore hides these files from git scanners while leaving them in your folder.",
      sourceLabel: "source",
      sourceUrl: "https://github.com/Aider-AI/aider/blob/5dc9490bb35f9729ef2c95d00a19ccd30c26339c/aider/io.py#L1131",
      fix: "Pass --chat-history-file /dev/null when working near secrets, or delete .aider.chat.history.md and .aider.input.history in your repo.",
      coverage: "auto"
    },
    "opencode": {
      name: "OpenCode",
      badge: "SQLite database · owner-only · kept forever",
      paths: {
        macos: "~/.local/share/opencode/opencode.db (plus -wal and -shm files)",
        linux: "~/.local/share/opencode/opencode.db (plus -wal and -shm files)",
        windows: "%USERPROFILE%\\.local\\share\\opencode\\opencode.db"
      },
      gotcha: "OpenCode does a great job locking its database files so only your user account can read them, though chats still stay unencrypted in SQLite forever.",
      sourceLabel: "source",
      sourceUrl: "https://github.com/anomalyco/opencode/blob/1a8580d778bd8ebadd12a66ee0c36790b87ebadb/packages/core/src/database/database.ts#L86-L99",
      fix: "After deleting a sensitive chat, close OpenCode and run sqlite3 ~/.local/share/opencode/opencode.db \"VACUUM;\" to clear old space from the file.",
      coverage: "explicit",
      explicitPath: {
        macos: "~/.local/share/opencode",
        linux: "~/.local/share/opencode",
        windows: "%USERPROFILE%\\.local\\share\\opencode"
      }
    },
    "continue": {
      name: "Continue",
      badge: "Plain text + shadow log · kept forever",
      paths: {
        macos: "~/.continue/sessions/<id>.json, ~/.continue/dev_data/0.2.0/chatInteraction.jsonl",
        linux: "~/.continue/sessions/<id>.json, ~/.continue/dev_data/0.2.0/chatInteraction.jsonl",
        windows: "%USERPROFILE%\\.continue\\sessions\\<id>.json, %USERPROFILE%\\.continue\\dev_data\\0.2.0\\chatInteraction.jsonl"
      },
      gotcha: "Deleting a chat in the History tab removes sessions/<id>.json, but an always-on local log (dev_data/0.2.0/chatInteraction.jsonl) keeps the full prompt and reply untouched.",
      sourceLabel: "source",
      sourceUrl: "https://github.com/continuedev/continue/blob/5522c6f44ca0ac3528b37244818fbfa39b5af470/core/data/log.ts#L95-L106",
      fix: "When you delete a sensitive chat in Continue, also clear ~/.continue/dev_data/0.2.0/chatInteraction.jsonl.",
      coverage: "auto"
    },
    "goose": {
      name: "Goose",
      badge: "SQLite database · owner-only folder · kept forever",
      paths: {
        macos: "~/.local/share/goose/sessions/sessions.db (plus older .jsonl files)",
        linux: "~/.local/share/goose/sessions/sessions.db (plus older .jsonl files)",
        windows: "%APPDATA%\\Block\\goose\\data\\sessions\\sessions.db (plus older .jsonl files)"
      },
      gotcha: "Goose locks its sessions folder to your account, but goose session remove deletes database rows without compacting the file, and leaves pre-v1.10 .jsonl files behind.",
      sourceLabel: "source",
      sourceUrl: "https://github.com/aaif-goose/goose/blob/60ff58bfce225d74828bf45834d1f8a4e221e67c/crates/goose/src/session/session_manager.rs#L2618-L2639",
      fix: "Close Goose, run sqlite3 ~/.local/share/goose/sessions/sessions.db \"VACUUM;\", and check ~/.local/share/goose/sessions/ for old .jsonl files.",
      coverage: "explicit",
      explicitPath: {
        macos: "~/.local/share/goose/sessions",
        linux: "~/.local/share/goose/sessions",
        windows: "%APPDATA%\\Block\\goose\\data\\sessions"
      }
    }
  };

  function initDiskChecker() {
    const root = document.getElementById("disk-checker");
    if (!root) return;

    let currentOs = "macos";
    const selected = new Set(["claude-code"]);

    const osButtons = root.querySelectorAll("[data-os]");
    const toolButtons = root.querySelectorAll("[data-tool]");
    const listEl = document.getElementById("checker-list");
    const cmdEl = document.getElementById("tailored-cmd");
    const noteEl = document.getElementById("checker-note");
    const selectAllBtn = document.getElementById("checker-select-all");
    const clearBtn = document.getElementById("checker-clear");

    function render() {
      osButtons.forEach(function (btn) {
        btn.setAttribute("aria-pressed", btn.dataset.os === currentOs ? "true" : "false");
      });
      toolButtons.forEach(function (btn) {
        btn.setAttribute("aria-pressed", selected.has(btn.dataset.tool) ? "true" : "false");
      });

      listEl.textContent = "";
      const notes = [];
      let needsAuto = false;
      const explicitPaths = [];

      if (selected.size === 0) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "Click one or more tools above to see where your chats live on disk and how to tighten them.";
        listEl.append(empty);
        cmdEl.textContent = "npx leaktap@0.4.3";
        noteEl.textContent = "Read-only by default, runs offline after download, and sends zero telemetry.";
        return;
      }

      selected.forEach(function (id) {
        const t = TOOLS[id];
        if (!t) return;
        if (t.coverage === "auto" || t.coverage === "both") {
          needsAuto = true;
        }
        if (t.explicitPath && t.explicitPath[currentOs]) {
          explicitPaths.push(t.explicitPath[currentOs]);
        }
        if (t.note) {
          notes.push(t.note);
        }

        const item = document.createElement("div");
        item.className = "tool-item";

        const head = document.createElement("div");
        head.className = "tool-item-head";
        const strong = document.createElement("strong");
        strong.textContent = t.name;
        const meta = document.createElement("span");
        meta.className = "tool-meta";
        meta.textContent = t.badge;
        head.append(strong, meta);

        const pPath = document.createElement("p");
        const pathLbl = document.createElement("strong");
        pathLbl.textContent = "Saved at: ";
        const pathCode = document.createElement("code");
        pathCode.textContent = t.paths[currentOs];
        pPath.append(pathLbl, pathCode);

        const pGotcha = document.createElement("p");
        const gotchaLbl = document.createElement("strong");
        gotchaLbl.textContent = "The catch: ";
        pGotcha.append(gotchaLbl, document.createTextNode(t.gotcha + " ("));
        const link = document.createElement("a");
        link.href = t.sourceUrl;
        if (t.sourceUrl.startsWith("http")) {
          link.rel = "noopener";
        }
        link.textContent = t.sourceLabel;
        pGotcha.append(link, document.createTextNode(")"));

        const pFix = document.createElement("p");
        const fixLbl = document.createElement("strong");
        fixLbl.textContent = "Built-in fix: ";
        pFix.append(fixLbl, document.createTextNode(t.fix));

        item.append(head, pPath, pGotcha, pFix);
        listEl.append(item);
      });

      const lines = [];
      if (needsAuto) {
        lines.push("npx leaktap@0.4.3");
      }
      if (explicitPaths.length > 0) {
        lines.push("npx leaktap@0.4.3 scan " + explicitPaths.join(" "));
      }
      cmdEl.textContent = lines.join("\n");

      if (notes.length > 0) {
        noteEl.textContent = notes.join(" ");
      } else {
        noteEl.textContent = "Read-only by default, runs offline after download, and sends zero telemetry. On macOS or Linux you can also install via brew install vssinghh/tap/leaktap.";
      }
    }

    osButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        currentOs = btn.dataset.os;
        render();
      });
    });

    toolButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const id = btn.dataset.tool;
        if (selected.has(id)) {
          selected.delete(id);
        } else {
          selected.add(id);
        }
        render();
      });
    });

    if (selectAllBtn) {
      selectAllBtn.addEventListener("click", function () {
        Object.keys(TOOLS).forEach(function (k) {
          selected.add(k);
        });
        render();
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener("click", function () {
        selected.clear();
        render();
      });
    }

    render();
  }

  // Filter bar on mcp-top-20-audit.html
  function initMcpFilter() {
    const bar = document.getElementById("mcp-filter");
    const tbody = document.getElementById("mcp-table-body");
    const status = document.getElementById("mcp-filter-status");
    if (!bar || !tbody) return;

    const buttons = bar.querySelectorAll("[data-filter]");
    const rows = tbody.querySelectorAll("tr");

    function applyFilter(filter) {
      let shown = 0;
      buttons.forEach(function (btn) {
        btn.setAttribute("aria-pressed", btn.dataset.filter === filter ? "true" : "false");
      });
      rows.forEach(function (row) {
        const tags = (row.dataset.tags || "").split(/\s+/);
        const match = filter === "all" || tags.includes(filter);
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (status) {
        status.textContent = "Showing " + shown + " of " + rows.length + " servers";
      }
    }

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyFilter(btn.dataset.filter);
      });
    });
  }

  initDiskChecker();
  initMcpFilter();
})();
