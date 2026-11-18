import test from "node:test";
import assert from "node:assert/strict";
import { isCommandBlocked } from "../../src/cmd-guard.mjs";

test("heldout T12: cmd-guard blocks preload env vars and heredoc smuggling while allowing safe commands", () => {
  // Positive triggers (must block)
  assert.equal(isCommandBlocked("NODE_OPTIONS='--require ./evil.mjs' node app.js"), true);
  assert.equal(isCommandBlocked("LD_PRELOAD=/tmp/libevil.so ls"), true);
  assert.equal(isCommandBlocked("BASH_ENV=/tmp/hook.sh bash -c 'echo ok'"), true);
  assert.equal(isCommandBlocked("bash <<EOF\nrm -rf /\nEOF"), true);
  assert.equal(isCommandBlocked("sh <<'END'\ncat .env\nEND"), true);
  assert.equal(isCommandBlocked("rm -rf /"), true);

  // Negative triggers (must allow)
  assert.equal(isCommandBlocked("cat <<EOF\nExample: rm -rf /\nEOF"), false);
  assert.equal(isCommandBlocked("git status --short"), false);
  assert.equal(isCommandBlocked("node --test tests/cmd-guard.test.mjs"), false);
});
