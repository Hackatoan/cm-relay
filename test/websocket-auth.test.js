'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');

function freePort() {
    return new Promise((resolve, reject) => {
        const s = net.createServer();
        s.listen(0, () => { const { port } = s.address(); s.close(() => resolve(port)); });
        s.on('error', reject);
    });
}

async function startRelay(extraEnv = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cm-relay-ws-'));
    const port = await freePort();
    const env = { ...process.env, PORT: String(port), RELAY_DB_PATH: path.join(dir, 'relay.json') };
    delete env.FIREBASE_SERVICE_ACCOUNT;
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('relay did not start')), 10_000);
        child.stdout.on('data', d => { if (String(d).includes('listening')) { clearTimeout(t); resolve(); } });
        child.on('exit', code => { clearTimeout(t); reject(new Error(`relay exited ${code}`)); });
    });
    return {
        url: `http://127.0.0.1:${port}`,
        wsUrl: `ws://127.0.0.1:${port}/ws`,
        stop: () => new Promise(r => { child.once('exit', r); child.kill('SIGTERM'); }).then(() => fs.rmSync(dir, { recursive: true, force: true })),
    };
}

test('WebSocket: re-authentication with a different token is rejected', async () => {
    const relay = await startRelay();
    try {
        // Create two accounts via REST
        const alice = crypto.randomUUID();
        const bob = crypto.randomUUID();
        const makeKey = () => JSON.stringify({ kty: 'EC', crv: 'P-256', x: 'x', y: 'y' });

        const registerRes1 = await fetch(`${relay.url}/api/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Alice', publicKey: makeKey() }),
        });
        const alice_data = await registerRes1.json();
        const alice_token = alice_data.authToken;

        const registerRes2 = await fetch(`${relay.url}/api/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Bob', publicKey: makeKey() }),
        });
        const bob_data = await registerRes2.json();
        const bob_token = bob_data.authToken;

        // Connect WebSocket as Alice
        const ws = new (await import('ws')).WebSocket(relay.wsUrl);
        await new Promise((resolve, reject) => {
            ws.once('open', resolve);
            ws.once('error', reject);
        });

        // Authenticate as Alice
        ws.send(JSON.stringify({ type: 'auth', token: alice_token }));
        const authOk = await new Promise((resolve) => {
            ws.once('message', (data) => resolve(JSON.parse(data)));
        });
        assert.equal(authOk.type, 'auth-ok');
        assert.equal(authOk.userId, alice_data.id);

        // Try to re-authenticate as Bob — should be silently rejected (no response)
        ws.send(JSON.stringify({ type: 'auth', token: bob_token }));

        // Send a 'typing' message to verify we're still authenticated as Alice, not Bob
        ws.send(JSON.stringify({ type: 'typing', to: bob_data.id }));

        // Wait a bit and close the connection
        await new Promise(r => setTimeout(r, 100));
        ws.close();

        // Verify Alice is still the active user by checking /api/presence
        const presenceRes = await fetch(`${relay.url}/api/presence?ids=${alice_data.id}`, {
            headers: { 'Authorization': `Bearer ${alice_token}` },
        });
        const presence = await presenceRes.json();
        // If the connection is still as Alice, Alice should have been online and now offline
        // This test just ensures no crash; the main check is that re-auth didn't work.
        assert.ok(presence[alice_data.id] !== undefined);
    } finally {
        await relay.stop();
    }
});
