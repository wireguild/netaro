import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { test } from "node:test";

const frontend = createRequire(new URL("../frontend/package.json", import.meta.url));

test("profile quota exposes the displayed percentage to screen readers", async () => {
  const { createElement } = frontend("react");
  const { renderToStaticMarkup } = frontend("react-dom/server");
  const { transformWithOxc } = await import(frontend.resolve("vite"));
  const file = new URL("../frontend/src/components/ui/progress.tsx", import.meta.url);
  const { code } = await transformWithOxc(readFileSync(file, "utf8"), file.pathname);
  const hooks = registerHooks({
    load(url, context, next) {
      if (url !== file.href) return next(url, context);
      return { shortCircuit: true, format: "module", source: code };
    },
  });
  try {
    const { Progress } = await import(file);
    for (const value of [0, 37.5, 100]) {
      const html = renderToStaticMarkup(createElement(Progress, { value }));
      assert.ok(html.includes(`aria-valuenow="${value}"`), html);
    }
  } finally {
    hooks.deregister();
  }
});
