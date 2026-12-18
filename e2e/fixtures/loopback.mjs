import { createServer, request } from "node:http";

// A loopback origin lets Chromium enforce KyUI's opener policy over test HTTP.
createServer((incoming, outgoing) => {
  const upstream = request({
    hostname: "kyui",
    port: 8080,
    path: incoming.url,
    method: incoming.method,
    headers: incoming.headers,
  }, (response) => {
    outgoing.writeHead(response.statusCode, response.headers);
    response.pipe(outgoing);
  });
  upstream.on("error", () => {
    if (outgoing.headersSent) outgoing.destroy();
    else outgoing.writeHead(502).end();
  });
  incoming.pipe(upstream);
}).listen(8080, "127.0.0.1");
