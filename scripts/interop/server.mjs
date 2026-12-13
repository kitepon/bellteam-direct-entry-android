// Real F26 server half for scripts/interop: speaks line-delimited base64 frames on stdio so the Swift client can be checked against src/auth-mediation/direct-entry.mjs itself.
import { generateKeyPairSync } from 'node:crypto'
import readline from 'node:readline'
import { pathToFileURL } from 'node:url'

// BELLTEAM_ROOT: a BellTeam checkout; this script drives the real F26 server module from it.
const root = process.env.BELLTEAM_ROOT
if (!root) { console.error('BELLTEAM_ROOT is not set'); process.exit(2) }
const load = async p => import(pathToFileURL(root + '/src/auth-mediation/' + p).href)
const { createAuthCore } = await load('core.mjs')
const { createItemCache } = await load('items.mjs')
const { emptyPolicy } = await load('policy.mjs')

const KEY = 'mac-1 qa-main password', CWD = '/srv/bellteam/bots/bot-a', SECRET = 'synthetic-pw-not-real'
const server = generateKeyPairSync('ed25519'), device = generateKeyPairSync('ed25519')
const raw = k => k.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
const pem = device.publicKey.export({ type: 'spki', format: 'pem' })
const store = { policy: { ...emptyPolicy(), vault: 'v', bots: { 'bot-a': { grants: [{ command: 'direct-entry ' + KEY }] } },
  direct_entries: { [KEY]: { origin: 'https://example.test', user: 'qa@example.test', label: 'QA account', device_key: pem } } }, read: async () => structuredClone(store.policy), write: async p => { store.policy = structuredClone(p) } }
const items = createItemCache({ runOp: async () => JSON.stringify({ fields: [{ label: 'entry_secret', value: SECRET }] }) })
const core = createAuthCore({ directEntry: { serverKey: server.privateKey, expirySeconds: 5 }, store, items, audit: () => {}, roots: () => ({ 'bot-a': CWD }) })
const out = (kind, value) => console.log(kind + ' ' + (Buffer.isBuffer(value) ? value.toString('base64') : JSON.stringify(value)))

out('setup', { serverPub: raw(server.publicKey), deviceSeed: device.privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32).toString('base64'), devicePem: pem, secret: SECRET })
const seat = core['direct-entry']({ device: 'mac-1', account: 'qa-main', field: 'password', botId: 'bot-a', via: 'mcp' }, {})
await new Promise(r => setTimeout(r, 20))
const session = core.openProviderSession(frame => out('frame', frame))
readline.createInterface({ input: process.stdin }).on('line', line => session.receive(Buffer.from(line.split(' ')[1], 'base64')))
const { status } = await seat
out('seat', status); process.exit(0)
