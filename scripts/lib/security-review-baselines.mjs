import { mkdir, writeFile, appendFile } from 'node:fs/promises'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { fingerprintSecurityArticleContent } from './security-feed-coverage.mjs'
import { classifyCatalogFailure } from './catalog-repair-evidence.mjs'
import { supportedInventoryExpansion } from './inventory-expansion.mjs'

// Reviewed 2026-09-23 against the exact previously accepted article hashes.
// These are article-specific wording equivalences, not global product equivalences.
const namingRules = {
  kb4261: { metadata: ['Microsoft Azure'] },
  kb4374: { article: ['Google Cloud'] },
  kb4712: { article: ['AWS', 'Google Cloud'] },
  kb4924: { metadata: ['AWS'] },
}

// Issue #45 reviewed only this forward change to the two VSPC Product headers.
const vspcProductHeaders = Object.freeze({
  kb4575: 'KB ID: 4575 Product: Veeam Service Provider Console | 4.0 | 5.0 | 6.0 | 7.0 | 8.0 | 8.1 | 9 | 9.1 | 9.2 | 9.3',
  kb4856: 'KB ID: 4856 Product: Veeam Service Provider Console | 9.2 | 9.3',
})

function reviewedVspcProductHeaderAddition(articleId, before, after) {
  if (!Object.hasOwn(vspcProductHeaders, articleId)) return false
  const header = before.match(/^.*? (KB ID: \d+ Product: .*?) Published: \d{4}-\d{2}-\d{2} Last Modified: \d{4}-\d{2}-\d{2}\b/)
  if (header?.[1] !== vspcProductHeaders[articleId]) return false
  const insertion = header[0].lastIndexOf(' Published:')
  return after === before.slice(0, insertion) + ' | 9.4' + before.slice(insertion)
}

// Issue #47 pinned this exact forward Management Pack Product header change.
function reviewedManagementPackProductHeaderChange(articleId, beforeFingerprint, after) {
  return articleId === 'kb4961'
    && beforeFingerprint === 'sha256:27829ce920e2885826d93ff004e1ddea67354cc5250034a5d1692b0e11a4ed18'
    && fingerprintSecurityArticleContent(after) === 'sha256:9eecbbcb0d1d4bad70487da3dacba8803df432bc7c1d92cfa067b7804693c5b5'
}

// The first hash on each row is the previous accepted text. The remaining
// hashes are the December 1 incident revision and, where present, the same
// revision with the live 13.2 Product header addition.
const reviewedInventoryRevisions = {
  kb3103: [
    'sha256:4e75b025a224ca292fa1e6194e6c50216fb2ddef41453689dc1f8927eded1d0c',
    'sha256:44c940643b52856aabc4057add9cf6ccc0efcfd4d1607a0086bf7ad0f1dadea2',
    'sha256:52e68246295ffb37aa2e76ad3d092a9b5a54045e8c4107431e9898a0ed3353bf',
  ],
  kb3108: [
    'sha256:2fbde7720f7bc4806005e7601286da4244c9d5e95a7e0e5cf4a10c993c1eb4f5',
    'sha256:9070be31d37c3c74bc1b5acd182cc82b36979e9859bb6e2d48c264a80e49f683',
    'sha256:b262151ea67bbf0d8bc1cf1324744d722a025f0f3763537a59ac54cbf95d1bbe',
  ],
  kb3109: [
    'sha256:83de254dcded34ee2a6b3f41303005523c342b1c334a6136af91972a9fd6e742',
    'sha256:4cf4ebeaf8399721b704b1d4520f8849f270d51c6c78e147d20985fcc8dd2427',
    'sha256:359ae56c4d85dc0fb2fa054487cd3e4dc0769cb8928437c8d9b0a9dc4b95d0ba',
  ],
  kb4858: [
    'sha256:6a331f76c90831dcad901a8649604193ad62f3a1f03523878a27b06dc8e27d8d',
    'sha256:6c3b6d8d5c90bf04edfe513252c73856f6b3e7e91fedaaabfdf85a1a37d97665',
  ],
  kb4962: [
    'sha256:a13e9e971b2f24553d200c54f02e8daa1e27058c440a297e96e17464f1db7cac',
    'sha256:e0db45a3e98cb8ae13cc7985cefe3a3b475ffb93726b178c999d1d04eb9a0e3b',
  ],
}

function reviewedInventoryRevision(articleId, before, after) {
  const [previous, ...accepted] = reviewedInventoryRevisions[articleId] ?? []
  return previous === before && accepted.includes(fingerprintSecurityArticleContent(after))
}

function canonicalNames(text, clouds = []) {
  for (const cloud of clouds) {
    text = text.replace(new RegExp(`\\bVeeam (?:Backup|Plug-In) for ${cloud}\\b`, 'gi'), `Veeam Backup for ${cloud}`)
  }
  return text
}

export function normalizeSecurityReviewText(articleId, text) {
  const rule = namingRules[articleId] ?? {}
  // Only the labelled metadata date is ignored. Dates in guidance remain significant.
  text = text.replace(/^(.*? KB ID: \d+ Product: .*? Published: \d{4}-\d{2}-\d{2} Last Modified: )\d{4}-\d{2}-\d{2}\b/, '$1[recorded separately]')
  text = text.replace(/^(.*? KB ID: \d+ Product: )(.*?)( Published: \d{4}-\d{2}-\d{2}\b)/,
    (_, prefix, products, suffix) => prefix + canonicalNames(products, rule.metadata) + suffix)
  return canonicalNames(text, rule.article).replace(/\s+/g, ' ').trim()
}

export function createSecurityReviewBaseline(articleId, normalizedText, reviewedFingerprint) {
  return {
    normalizedText,
    contentFingerprint: fingerprintSecurityArticleContent(normalizedText),
    comparisonFingerprint: fingerprintSecurityArticleContent(normalizeSecurityReviewText(articleId, normalizedText)),
    ...(reviewedFingerprint ? { reviewedFingerprint } : {}),
  }
}

export function reconcileSecurityReviewBaselines({ baselines, previousStates, states, texts, policies = {}, allowReviewedPolicyTransition = false }) {
  if (baselines.schemaVersion !== 1) throw new Error('Unsupported security review baseline schema')
  const continuityStates = structuredClone(previousStates)
  const previousById = new Map(continuityStates.map(state => [state.articleId, state]))
  const acceptedFingerprints = {}
  const equivalentChanges = []
  const inventoryChanges = []
  const next = { schemaVersion: 1, articles: {} }
  for (const state of states) {
    const id = state.articleId
    const text = texts[id]
    if (typeof text !== 'string' || !text.trim()) throw new Error(`Missing article text for ${id}`)
    const baseline = baselines.articles[id]
    const previous = previousById.get(id)
    const policyFingerprint = policies[id]?.contentFingerprint
    let equivalent = false
    if (baseline) {
      const policyTransition = allowReviewedPolicyTransition && policyFingerprint && policyFingerprint !== baseline.reviewedFingerprint && policyFingerprint === state.contentFingerprint
      const checked = createSecurityReviewBaseline(id, baseline.normalizedText, baseline.reviewedFingerprint)
      if (checked.contentFingerprint !== baseline.contentFingerprint || checked.comparisonFingerprint !== baseline.comparisonFingerprint
        || (previous?.contentFingerprint && previous.contentFingerprint !== baseline.contentFingerprint)
        || (baseline.reviewedFingerprint !== policyFingerprint && !policyTransition)) {
        throw new Error(`Security review baseline is inconsistent for ${id}; review the baseline and catalogue together`)
      }
      const inventoryExpanded = reviewedInventoryRevision(id, checked.contentFingerprint, text)
        || supportedInventoryExpansion(id, normalizeSecurityReviewText(id, baseline.normalizedText), normalizeSecurityReviewText(id, text))
      equivalent = policyTransition || checked.comparisonFingerprint === fingerprintSecurityArticleContent(normalizeSecurityReviewText(id, text))
        || inventoryExpanded || reviewedVspcProductHeaderAddition(id, baseline.normalizedText, text)
        || reviewedManagementPackProductHeaderChange(id, checked.contentFingerprint, text)
      if (equivalent && previous?.contentFingerprint) {
        // Only the text fingerprint is reconciled. Product scope, classification,
        // CVE inventory and all downstream coverage checks still run unchanged.
        previous.contentFingerprint = state.contentFingerprint
        if (baseline.contentFingerprint !== state.contentFingerprint) (inventoryExpanded ? inventoryChanges : equivalentChanges).push(id)
        if (policyFingerprint || policies[id]?.classification === 'inventory') acceptedFingerprints[id] = state.contentFingerprint
      }
    }
    next.articles[id] = createSecurityReviewBaseline(id, text, policyFingerprint)
  }
  return { continuityStates, acceptedFingerprints, equivalentChanges, inventoryChanges, next }
}

// One exact changed span, with shared context, keeps reports readable without
// hiding any changed text. Full before/after text is retained in review.json.
export function changedTextSpan(before, after) {
  const left = before.split(/\s+/)
  const right = after.split(/\s+/)
  let start = 0
  while (start < left.length && start < right.length && left[start] === right[start]) start++
  let end = 0
  while (end < left.length - start && end < right.length - start && left[left.length - end - 1] === right[right.length - end - 1]) end++
  return {
    before: left.slice(Math.max(0, start - 12), Math.min(left.length, left.length - end + 12)).join(' '),
    after: right.slice(Math.max(0, start - 12), Math.min(right.length, right.length - end + 12)).join(' '),
  }
}

function escapeMarkdown(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/([\\`*_[\]#|])/g, '\\$1')
}

export async function writeSecurityReviewReport({ directory, baselines, texts, catalog, error, equivalentChanges = [], inventoryChanges = [], summaryPath, partial = false }) {
  const changes = Object.entries(texts).flatMap(([articleId, after]) => {
    const before = baselines.articles[articleId]?.normalizedText
    if (before === after && !(error?.report?.findings ?? []).some(finding => finding.articleId === articleId)) return []
    return [{
      articleId, url: `https://www.veeam.com/${articleId}`,
      disposition: before === undefined ? (error ? 'new-source-review' : 'baseline-capture') : equivalentChanges.includes(articleId) ? 'approved-equivalence' : inventoryChanges.includes(articleId) ? 'supported-inventory-expansion' : error ? 'review-required' : 'validated-refresh',
      acceptedPageState: catalog.securityFeedPageStates?.find(state => state.articleId === articleId),
      acceptedRoute: catalog.securityFeedRoutes?.find(route => route.articleId === articleId),
      affectedFindingIds: catalog.securityFindings.filter(f => f.sourceIds?.includes(articleId)).map(f => f.id),
      before: before ?? null, after,
      diff: before === undefined ? null : changedTextSpan(before, after),
    }]
  })
  const report = {
    schemaVersion: 1, ok: !error, status: partial ? 'partial' : error ? 'blocked' : 'complete',
    capturedAt: new Date().toISOString(),
    baseCommit: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    ...(error ? { error: { message: error.message, code: error.code, report: error.report, diagnostic: error.diagnostic, articleIds: error.articleIds }, triage: classifyCatalogFailure(error) } : {}),
    equivalentChanges, inventoryChanges, changes,
  }
  const lines = ['# Catalogue source review', '', partial ? 'Partial refresh. Failed product groups retain their previous data and accepted baselines; successful groups passed their checks.' : error ? 'Refresh blocked. The previous catalogue and accepted baselines are retained.' : 'All catalogue checks passed.', '']
  if (error) lines.push(`Error: ${escapeMarkdown(error.message)}`, '')
  if (error?.report?.findings) lines.push(...error.report.findings.map(finding => `- ${escapeMarkdown(finding.articleId ?? 'catalog')}: ${escapeMarkdown(finding.code)}`), '')
  lines.push(`Approved wording/date changes: ${equivalentChanges.join(', ') || 'none'}.`, '')
  lines.push(`Recognized inventory additions (subject to final CVE coverage): ${inventoryChanges.join(', ') || 'none'}.`, '')
  for (const change of changes.filter(c => c.disposition !== 'baseline-capture')) {
    lines.push(`## ${change.articleId}`, '', `Source: ${change.url}`, '', `Disposition: ${change.disposition}`, '',
      `Affected findings: ${change.affectedFindingIds.join(', ') || 'none; see article classification and scope in review.json'}`, '',
      `Before: ${escapeMarkdown(change.diff?.before ?? 'No previously accepted article')}`, '', `After: ${escapeMarkdown(change.diff?.after ?? change.after)}`, '')
  }
  if (changes.some(c => c.disposition === 'baseline-capture')) lines.push('First accepted text captures are included in review.json.', '')
  lines.push('Full accepted and fetched texts, changed spans, and structured gate findings are in review.json.', '')
  const markdown = lines.join('\n')
  await mkdir(directory, { recursive: true })
  await writeFile(join(directory, 'review.json'), `${JSON.stringify(report, null, 2)}\n`)
  await writeFile(join(directory, 'review.md'), markdown)
  if (summaryPath) await appendFile(summaryPath, markdown.length <= 500_000 ? markdown : 'Catalogue source review is available in the catalogue-source-review artifact.\n')
  return report
}
