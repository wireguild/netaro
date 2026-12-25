const debuggerURL = new URL(
  "http://127.0.0.1:" + Number(process.env.NETARO_TEST_BROWSER) + "/",
);

const tab = await fetch(new URL("/json/new?about:blank", debuggerURL), {
  method: "PUT",
}).then((response) => response.json());
const socket = new WebSocket(tab.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, { once: true });
  socket.addEventListener("error", reject, { once: true });
});
const commands = new Map();
socket.addEventListener("close", () => {
  for (const command of commands.values())
    command.reject(new Error("Chrome disconnected"));
  commands.clear();
});
const responses = [];
const errors = [];
let sequence = 0;
socket.addEventListener("message", ({ data }) => {
  const { id, result, error, method, params } = JSON.parse(data);
  if (id) {
    const command = commands.get(id);
    commands.delete(id);
    if (error) command.reject(error);
    else command.resolve(result);
  }
  if (method === "Network.responseReceived") {
    const response = params.response;
    const url = new URL(response.url);
    if (response.status >= 400)
      responses.push({ path: url.pathname, status: response.status });
  }
  if (method === "Runtime.exceptionThrown")
    errors.push(
      params.exceptionDetails.exception?.description ||
        params.exceptionDetails.text,
    );
  if (
    method === "Audits.issueAdded" &&
    params.issue.code === "ContentSecurityPolicyIssue"
  )
    errors.push(params.issue.code);
});

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    commands.set(++sequence, { resolve, reject });
    socket.send(JSON.stringify({ id: sequence, method, params }));
  });
}
async function evaluate(fn, ...args) {
  const result = await send("Runtime.evaluate", {
    expression: `(${fn})(...${JSON.stringify(args)})`,
    returnByValue: true,
    awaitPromise: true,
  });
  if (result.exceptionDetails)
    throw new Error(
      result.exceptionDetails.exception?.description ||
        result.exceptionDetails.text,
    );
  return result.result.value;
}
async function wait(fn, ...args) {
  const due = Date.now() + 16_000;
  do {
    const value = await evaluate(fn, ...args);
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 125));
  } while (Date.now() < due);
  const notices = await evaluate(() =>
    [
      ...document.querySelectorAll(
        '[data-notice],[role="dialog"] [role="alert"]',
      ),
    ].map((node) => node.textContent),
  );
  throw new Error(
    `Timed out: ${fn}. Arguments: ${JSON.stringify(args.slice(0, 1))}. Notices: ${JSON.stringify(notices)}. Latest HTTP: ${JSON.stringify(responses.slice(-10))}`,
  );
}

export { send, evaluate, wait, socket, errors, responses };
