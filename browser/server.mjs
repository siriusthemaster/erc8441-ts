import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import process from 'node:process';
import { URL } from 'node:url';

const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/sdk.js', ['sdk.js', 'text/javascript']],
  ['/worker.mjs', ['worker.mjs', 'text/javascript']],
]);
const server = createServer(async (request, response) => {
  const file = files.get(request.url);
  if (!file) { response.writeHead(404).end(); return; }
  try {
    const body = await readFile(new URL(`../.browser/public/${file[0]}`, import.meta.url));
    response.writeHead(200, { 'Content-Type': file[1], 'Cache-Control': 'no-store' }).end(body);
  } catch {
    response.writeHead(500).end();
  }
});
server.listen(Number(process.env.BROWSER_TEST_PORT ?? 18441), '127.0.0.1');
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close());
