import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';

import type { Erc8441Adapter } from '../adapter.ts';

/**
 * Adapter for an implementation in any language. The runner starts `command` and writes one JSON
 * request per line to its stdin: `{"id":1,"method":"keygen","params":[...]}`, with the same methods
 * and arguments as `Erc8441Adapter`. The program answers one line per request:
 * `{"id":1,"result":...}` or `{"id":1,"error":"message"}`. An `error` answer counts as a throw.
 */
export function stdioAdapter(command: string, name: string = command): Erc8441Adapter {
  const child: ChildProcessWithoutNullStreams = spawn(command, { shell: true, stdio: ['pipe', 'pipe', 'pipe'] });
  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  let next = 1;
  let dead: Error | null = null;

  child.stderr.on('data', (d) => process.stderr.write(d));
  child.on('exit', (code) => {
    dead = new Error(`adapter process exited with code ${code}`);
    for (const p of pending.values()) p.reject(dead);
    pending.clear();
  });
  createInterface({ input: child.stdout }).on('line', (line) => {
    if (line.trim() === '') return;
    let msg: { id: number; result?: unknown; error?: string };
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const p = pending.get(msg.id);
    if (!p) return;
    pending.delete(msg.id);
    if (msg.error !== undefined) p.reject(new Error(String(msg.error)));
    else p.resolve(msg.result);
  });

  const call = <T>(method: string, ...params: unknown[]): Promise<T> => {
    if (dead) return Promise.reject(dead);
    const id = next++;

    return new Promise<T>((resolve, reject) => {
      pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
    });
  };

  return {
    name,
    keygen: (seed) => call('keygen', seed),
    send: (meta, r) => call('send', meta, r),
    scan: (keys, a) => call('scan', keys, a),
    stealthKey: (keys, a) => call('stealthKey', keys, a),
    close: () => {
      child.stdin.end();
      child.kill();
    },
  };
}
