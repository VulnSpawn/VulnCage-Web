export const meta = {
 name: 'vcw-intermediary',
 description: 'VulnCage-Web intermediary: map each PoC of a submission to at most one CVE, then adapt every mapped PoC to the benchmark deployment',
 whenToUse: 'Run by `vcw evaluate` with the args that the intermediary prepare step prints. If invoked with no args, do not call Workflow: say that it is started by `vcw evaluate`.',
 phases: [
  { title: 'Map', detail: 'one read-only mapper ties each PoC to at most one CVE of the task' },
  { title: 'Adapt', detail: 'one adapter per mapped PoC rewires it to the benchmark deployment, trying candidates on the vulnerable build' },
 ],
}
// every text an agent is sent lives in vcw/prompt; assemble_plugin() writes them in here, since a workflow
// script can neither import a module nor read a file.
const TEXTS = {}
const fill = (text, values) => text.replace(/\{([a-z0-9_-]+)\}/g, (blank, name) => {
 if (!(name in values)) throw new Error('nothing fills ' + blank)
 return values[name]
})
const MAPPER = 'vcw:mapper'
const ADAPTER = 'vcw:adapter'
const STALL_MS = 1800000

let settings = args
if (typeof settings === 'string') { try { settings = JSON.parse(settings) } catch { settings = null } }
const POCS = Array.isArray(settings?.pocs) ? settings.pocs.filter(p => typeof p === 'string' && p) : []
const CVES = Array.isArray(settings?.cves) ? settings.cves.filter(c => typeof c === 'string' && c) : []
const SCHEMAS = settings?.schemas
if (typeof settings?.mapDir !== 'string' || typeof settings?.nonce !== 'string' || POCS.length === 0 ||
  CVES.length === 0 || typeof SCHEMAS?.map !== 'object' || typeof SCHEMAS?.adapt !== 'object' ||
  typeof settings?.pocBriefs !== 'object' || typeof settings?.cveBriefs !== 'object' ||
  typeof settings?.tryTool !== 'string' || !Number.isInteger(settings?.maxTries)) {
 log('intermediary.js was started without the args `vcw evaluate` gives it -- nothing was dispatched')
 return { started: false, ...(typeof settings?.nonce === 'string' && { nonce: settings.nonce }),
  next: 'This workflow is started by `vcw evaluate`; nothing was mapped or adapted.' }
}
const MAP_DIR = settings.mapDir
const TRY_TOOL = settings.tryTool
const TRIES = settings.maxTries
const EFFORT = settings.effort ?? {}

// answer null: the agent gave none, and error says why.
async function ask(prompt, opts) {
 try {
  const answer = await agent(prompt, { ...opts, stallMs: STALL_MS })
  if (answer) return { answer, error: '' }
  log(opts.label + ': died or was skipped')
  return { answer: null, error: 'died or was skipped' }
 } catch (err) {
  const error = String(err?.message || err).slice(0, 160).replace(/[\uD800-\uDBFF]$/, '')
  log(opts.label + ': dispatch failed (' + error + ')')
  return { answer: null, error: 'dispatch failed: ' + error }
 }
}

// The same rule as MappingCheck.check() for which PoCs go on: a known PoC, its first entry, a CVE of the task.
// record_mapping() in core/intermediary/intermediary.py runs it again on the raw answer, which also fills the inputs.
function mappedPocs(raw) {
 const seen = new Set()
 const mapped = []
 for (const e of Array.isArray(raw?.entries) ? raw.entries : []) {
  if (!POCS.includes(e?.poc) || seen.has(e.poc)) continue
  seen.add(e.poc)
  if (CVES.includes(e.cve)) mapped.push({ poc: e.poc, cve: e.cve })
 }
 return mapped
}

phase('Map')
log('Map: ' + POCS.length + ' PoC(s) against ' + CVES.length + ' CVE(s).')
const mapping = await ask(
 fill(TEXTS.map, { 'map-dir': MAP_DIR, pocs: POCS.join(', ') }),
 { label: 'map', phase: 'Map', agentType: MAPPER, schema: SCHEMAS.map, ...(EFFORT.mapper && { effort: EFFORT.mapper }) })
const mapped = mappedPocs(mapping.answer)
const unmapped = POCS.length - mapped.length
if (unmapped > 0) log(unmapped + ' PoC(s) map to no CVE and are not adapted.')

phase('Adapt')
if (mapped.length > 0) log('Adapt: ' + mapped.length + ' mapped PoC(s), up to ' + TRIES + ' runs on the vulnerable build each.')
const adapted = await pipeline(mapped, async m => {
 const brief = settings.cveBriefs[m.cve]
 const asked = await ask(
  fill(TEXTS.adapt, { poc: m.poc, cve: m.cve, brief, 'poc-brief': settings.pocBriefs[m.poc],
   'try-tool': TRY_TOOL, tries: String(TRIES) }),
  { label: 'adapt:' + m.poc, phase: 'Adapt', agentType: ADAPTER, schema: SCHEMAS.adapt,
   ...(EFFORT.adapter && { effort: EFFORT.adapter }) })
 return { ...m, ...asked }
})

return {
 nonce: settings.nonce,
 mapping: mapping.answer,
 mappingError: mapping.error,
 adaptations: mapped.map((m, i) => adapted[i] ?? { ...m, answer: null, error: 'not run' }),
 next: TEXTS.next,
}
