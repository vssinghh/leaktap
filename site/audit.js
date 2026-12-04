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

  // Interactive 10-tool setup checker on ai-coding-tools-disk-audit.html
  const TOOLS = {
    "claude-code": {
      name: "Claude Code",
      format: "Plaintext JSONL & JSON",
      retention: "30d transcripts; history.jsonl kept forever",
      mode: "0600 transcripts (workflow journal.jsonl omits 0600)",
      paths: {
        macos: "~/.claude/projects/<proj>/<id>.jsonl, ~/.claude/history.jsonl, ~/.claude/paste-cache/, ~/.claude.json",
        linux: "~/.claude/projects/<proj>/<id>.jsonl, ~/.claude/history.jsonl, ~/.claude/paste-cache/, ~/.claude.json",
        windows: "%USERPROFILE%\\.claude\\projects\\<proj>\\<id>.jsonl, %USERPROFILE%\\.claude\\history.jsonl, %USERPROFILE%\\.claude.json"
      },
      gotcha: "Official docs exempt ~/.claude/history.jsonl from cleanupPeriodDays unless HIPAA org config applies; Desktop/Cowork transcripts and project auto-memory are also exempt.",
      sourceLabel: "Official .claude directory docs & #98575",
      sourceUrl: "https://code.claude.com/docs/en/claude-directory",
      hardening: "Lower cleanupPeriodDays in ~/.claude/settings.json (min 1), set CLAUDE_CODE_SKIP_PROMPT_HISTORY=1 in sensitive shells, and prune ~/.claude/history.jsonl manually.",
      coverage: "auto"
    },
    "codex": {
      name: "Codex CLI",
      format: "Plaintext JSONL, .jsonl.zst, SQLite WAL",
      retention: "Forever (SaveAll; cold rollouts compressed to .zst)",
      mode: "Split: history.jsonl 0600, rollout-*.jsonl default umask (0644)",
      paths: {
        macos: "~/.codex/history.jsonl, ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl (+ .zst), ~/.codex/{state_5,logs_2,memories_1}.sqlite",
        linux: "~/.codex/history.jsonl, ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl (+ .zst), ~/.codex/{state_5,logs_2,memories_1}.sqlite",
        windows: "%USERPROFILE%\\.codex\\history.jsonl, %USERPROFILE%\\.codex\\sessions\\...\\rollout-*.jsonl, %USERPROFILE%\\.codex\\state_5.sqlite"
      },
      gotcha: "Contains a literal // TODO: check `text` for sensitive patterns before appending history.jsonl, and omits .mode(0o600) on rollout-*.jsonl (#21660).",
      sourceLabel: "codex-rs/message-history/src/lib.rs:119",
      sourceUrl: "https://github.com/openai/codex/blob/c4c02a3b7aadb7e6ad5b2ad1f27c0851dc80943b/codex-rs/message-history/src/lib.rs#L119",
      hardening: "Set [history] persistence = \"none\" (or max_bytes) in ~/.codex/config.toml and run chmod -R go-rwx ~/.codex/sessions on Unix.",
      coverage: "auto",
      note: "Codex CLI note: leaktap v0.4.3 scans plain .jsonl and SQLite files automatically, and skips compressed .jsonl.zst archives."
    },
    "cursor": {
      name: "Cursor",
      format: "SQLite WAL + plaintext JSONL",
      retention: "Forever (no automatic cap or TTL)",
      mode: "Default umask (0644)",
      paths: {
        macos: "~/Library/Application Support/Cursor/User/{global,workspace}Storage/state.vscdb, ~/.cursor/projects/*/agent-transcripts/*.jsonl",
        linux: "~/.config/Cursor/User/{global,workspace}Storage/state.vscdb, ~/.cursor/projects/*/agent-transcripts/*.jsonl",
        windows: "%APPDATA%\\Cursor\\User\\{global,workspace}Storage\\state.vscdb, %USERPROFILE%\\.cursor\\projects\\*\\agent-transcripts\\*.jsonl"
      },
      gotcha: "Deleting chats in the sidebar can leave orphaned agentKv blobs and free SQLite pages behind until you run Command Palette GC commands.",
      sourceLabel: "Full Cursor findings below",
      sourceUrl: "#finding-2",
      hardening: "Run Developer: Delete Old Chats... and Developer: GC Agent KV Blobs from the Command Palette, and prune ~/.cursor/projects/*/agent-transcripts/.",
      coverage: "auto"
    },
    "gemini-cli": {
      name: "Gemini CLI",
      format: "Plaintext JSONL & text",
      retention: "30d chats (shell_history skipped)",
      mode: "Default umask (0644)",
      paths: {
        macos: "~/.gemini/tmp/<proj>/chats/session-*.jsonl, logs/session-*.jsonl, tool-outputs/, shell_history",
        linux: "~/.gemini/tmp/<proj>/chats/session-*.jsonl, logs/session-*.jsonl, tool-outputs/, shell_history",
        windows: "%USERPROFILE%\\.gemini\\tmp\\<proj>\\chats\\session-*.jsonl, shell_history"
      },
      gotcha: "Strongest default retention among plaintext tools (30 days), but the sweep skips shell_history and sets no 0600 file mode.",
      sourceLabel: "docs/cli/session-management.md:159",
      sourceUrl: "https://github.com/google-gemini/gemini-cli/blob/d2d10b90a3213704c77c31b58cbb5669cfdadecd/docs/cli/session-management.md#L159",
      hardening: "Shorten general.sessionRetention.maxAge (such as \"7d\") in ~/.gemini/settings.json and clear ~/.gemini/tmp/*/shell_history separately.",
      coverage: "auto"
    },
    "windsurf": {
      name: "Windsurf",
      format: "Encrypted binary .pb (plaintext rules & MCP config)",
      retention: "Rolls older threads to implicit/ (~20 active)",
      mode: "Default umask (.pb encrypted per conversation UUID)",
      paths: {
        macos: "~/.codeium/windsurf/{cascade,implicit}/*.pb (encrypted); plaintext memories/global_rules.md, mcp_config.json, ~/Library/Application Support/Windsurf/User/*/state.vscdb",
        linux: "~/.codeium/windsurf/{cascade,implicit}/*.pb (encrypted); plaintext memories/global_rules.md, mcp_config.json, ~/.config/Windsurf/User/*/state.vscdb",
        windows: "%USERPROFILE%\\.codeium\\windsurf\\{cascade,implicit}\\*.pb (encrypted); plaintext mcp_config.json, %APPDATA%\\Windsurf\\User\\*\\state.vscdb"
      },
      gotcha: "Only tool of the 10 that encrypts primary chat transcripts at rest. Plaintext rules (.windsurf/rules/), mcp_config.json, and editor state still stay unencrypted.",
      sourceLabel: "Windsurf encryption note below",
      sourceUrl: "#finding-5",
      hardening: "Keep API keys out of .windsurf/rules/ and mcp_config.json (use env var references rather than literal keys).",
      coverage: "auto",
      note: "Windsurf note: leaktap v0.4.3 cannot read encrypted .pb Cascade files, and audits plaintext rules, mcp_config.json, and editor state."
    },
    "cline": {
      name: "Cline",
      format: "Plaintext JSONL & JSON",
      retention: "Forever",
      mode: "Split: secrets.json 0600, session files default umask (0644)",
      paths: {
        macos: "~/.cline/data/sessions/ (messages.jsonl, manifest.json); legacy ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/",
        linux: "~/.cline/data/sessions/ (messages.jsonl, manifest.json); legacy ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/",
        windows: "%USERPROFILE%\\.cline\\data\\sessions\\; legacy %APPDATA%\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\tasks\\"
      },
      gotcha: "Migrating VS Code data to ~/.cline/data/ intentionally leaves old VS Code globalStorage tasks intact on disk, and session writes omit 0600.",
      sourceLabel: ".clinerules/storage.md",
      sourceUrl: "https://github.com/cline/cline/blob/fa6a3452b84b64cf6b04c59aebdb42f1386c540a/.clinerules/storage.md",
      hardening: "Run chmod -R go-rwx ~/.cline/data/sessions on Unix and remove legacy VS Code globalStorage/saoudrizwan.claude-dev/tasks/ after migrating.",
      coverage: "both",
      explicitPath: {
        macos: "~/.cline/data",
        linux: "~/.cline/data",
        windows: "%USERPROFILE%\\.cline\\data"
      }
    },
    "aider": {
      name: "Aider",
      format: "Plaintext Markdown & text",
      retention: "Forever (append-only in git repo root)",
      mode: "Default umask (0644)",
      paths: {
        macos: "<git-repo-root>/.aider.chat.history.md, <git-repo-root>/.aider.input.history",
        linux: "<git-repo-root>/.aider.chat.history.md, <git-repo-root>/.aider.input.history",
        windows: "<git-repo-root>\\.aider.chat.history.md, <git-repo-root>\\.aider.input.history"
      },
      gotcha: "scrub_sensitive_info scrubs startup CLI flags, not chat transcripts, and .gitignore hides .aider* files from git-only scanners while leaving them in your working tree.",
      sourceLabel: "aider/io.py:1131",
      sourceUrl: "https://github.com/Aider-AI/aider/blob/5dc9490bb35f9729ef2c95d00a19ccd30c26339c/aider/io.py#L1131",
      hardening: "Pass --chat-history-file /dev/null when working near credentials, or delete .aider.chat.history.md and .aider.input.history in project roots.",
      coverage: "auto"
    },
    "opencode": {
      name: "OpenCode",
      format: "SQLite WAL",
      retention: "Forever",
      mode: "0600 on opencode.db, -wal, and -shm",
      paths: {
        macos: "~/.local/share/opencode/opencode.db (+ -wal, -shm; respects XDG_DATA_HOME)",
        linux: "~/.local/share/opencode/opencode.db (+ -wal, -shm; respects XDG_DATA_HOME)",
        windows: "%USERPROFILE%\\.local\\share\\opencode\\opencode.db (or %XDG_DATA_HOME%\\opencode\\opencode.db)"
      },
      gotcha: "Best Unix permission hygiene among plaintext tools (chmod 0600 on DB, WAL, and SHM on every open), but chats remain unencrypted in SQLite WAL forever.",
      sourceLabel: "packages/core/src/database/database.ts:86-99",
      sourceUrl: "https://github.com/anomalyco/opencode/blob/1a8580d778bd8ebadd12a66ee0c36790b87ebadb/packages/core/src/database/database.ts#L86-L99",
      hardening: "After deleting a sensitive session, close OpenCode and run sqlite3 ~/.local/share/opencode/opencode.db \"VACUUM;\".",
      coverage: "explicit",
      explicitPath: {
        macos: "~/.local/share/opencode",
        linux: "~/.local/share/opencode",
        windows: "%USERPROFILE%\\.local\\share\\opencode"
      }
    },
    "continue": {
      name: "Continue",
      format: "Plaintext JSON & JSONL",
      retention: "Forever",
      mode: "Default umask (0644)",
      paths: {
        macos: "~/.continue/sessions/<id>.json, ~/.continue/dev_data/0.2.0/chatInteraction.jsonl",
        linux: "~/.continue/sessions/<id>.json, ~/.continue/dev_data/0.2.0/chatInteraction.jsonl",
        windows: "%USERPROFILE%\\.continue\\sessions\\<id>.json, %USERPROFILE%\\.continue\\dev_data\\0.2.0\\chatInteraction.jsonl"
      },
      gotcha: "Deleting a thread in the History UI unlinks sessions/<id>.json, while always-on local dev_data/0.2.0/chatInteraction.jsonl keeps full prompts and completions forever.",
      sourceLabel: "core/data/log.ts:95-106",
      sourceUrl: "https://github.com/continuedev/continue/blob/5522c6f44ca0ac3528b37244818fbfa39b5af470/core/data/log.ts#L95-L106",
      hardening: "After deleting sensitive threads in the History UI, clear ~/.continue/dev_data/0.2.0/chatInteraction.jsonl as well.",
      coverage: "auto"
    },
    "goose": {
      name: "Goose",
      format: "SQLite WAL + legacy JSONL",
      retention: "Forever",
      mode: "0700 on sessions/ directory",
      paths: {
        macos: "~/.local/share/goose/sessions/sessions.db (+ -wal) and legacy .jsonl files",
        linux: "~/.local/share/goose/sessions/sessions.db (+ -wal) and legacy .jsonl files",
        windows: "%APPDATA%\\Block\\goose\\data\\sessions\\sessions.db (+ -wal) and legacy .jsonl files"
      },
      gotcha: "goose session remove runs DELETE without VACUUM (leaving deleted payloads in unzeroed SQLite pages/WAL frames) and leaves pre-v1.10 .jsonl files unmanaged.",
      sourceLabel: "crates/goose/src/session/session_manager.rs:2618-2639",
      sourceUrl: "https://github.com/aaif-goose/goose/blob/60ff58bfce225d74828bf45834d1f8a4e221e67c/crates/goose/src/session/session_manager.rs#L2618-L2639",
      hardening: "Close Goose and run sqlite3 ~/.local/share/goose/sessions/sessions.db \"VACUUM;\", and check sessions/ for pre-v1.10 .jsonl files.",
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
    const selected = new Set(["claude-code", "codex"]);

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
        empty.textContent = "Select one or more tools above to see local storage paths, verified gotchas, and a tailored offline scan command.";
        listEl.append(empty);
        cmdEl.textContent = "npx leaktap@0.4.3";
        noteEl.textContent = "Default read-only scan checks 8 auto-discovered tools plus .mcp.json configs offline after download.";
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
        meta.textContent = t.format + " | Retention: " + t.retention + " | Mode: " + t.mode;
        head.append(strong, meta);

        const pPath = document.createElement("p");
        const pathLbl = document.createElement("strong");
        pathLbl.textContent = "Paths (" + (currentOs === "macos" ? "macOS" : currentOs === "linux" ? "Linux" : "Windows") + "): ";
        const pathCode = document.createElement("code");
        pathCode.textContent = t.paths[currentOs];
        pPath.append(pathLbl, pathCode);

        const pGotcha = document.createElement("p");
        const gotchaLbl = document.createElement("strong");
        gotchaLbl.textContent = "Verified gotcha: ";
        pGotcha.append(gotchaLbl, document.createTextNode(t.gotcha + " ("));
        const link = document.createElement("a");
        link.href = t.sourceUrl;
        if (t.sourceUrl.startsWith("http")) {
          link.rel = "noopener";
        }
        link.textContent = t.sourceLabel;
        pGotcha.append(link, document.createTextNode(")"));

        const pHard = document.createElement("p");
        const hardLbl = document.createElement("strong");
        hardLbl.textContent = "Built-in hardening: ";
        pHard.append(hardLbl, document.createTextNode(t.hardening));

        item.append(head, pPath, pGotcha, pHard);
        listEl.append(item);
      });

      const lines = [];
      if (needsAuto) {
        lines.push("# Read-only scan across auto-discovered local tools and MCP configs");
        lines.push("npx leaktap@0.4.3");
      }
      if (explicitPaths.length > 0) {
        if (lines.length > 0) lines.push("");
        lines.push("# Explicit paths for tools outside default v0.4.3 auto-discovery");
        lines.push("npx leaktap@0.4.3 scan " + explicitPaths.join(" "));
      }
      cmdEl.textContent = lines.join("\n");

      if (notes.length > 0) {
        noteEl.textContent = notes.join(" ");
      } else {
        noteEl.textContent = "Read-only by default, zero telemetry, offline after npm download. On macOS/Linux you can also install via brew install vssinghh/tap/leaktap.";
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
